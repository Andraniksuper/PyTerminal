#!/usr/bin/env python3
"""
TerminalOS Desktop - a full-screen, macOS-style desktop that runs ON TOP of main.py.

This file is a layer, not a separate program: main.py is the only entry point. It creates the
Terminal (accounts, Boot Guard, plugins) and then hands that same Terminal object to this layer.

    python main.py             opens the desktop when run from a terminal that can show one
    python main.py --gui       always the desktop (TerminalOS.app uses this)
    python main.py --text      the plain text terminal
    ... --windowed / --light   normal window instead of full screen / light appearance
    gui [--windowed] [--light] a command inside the text terminal: opens the desktop on that session
    python gui.py [...]        still works: a shim that just runs  python main.py --gui [...]

What you get:
  * a login screen (user avatars, password box, "New User...", "Shut Down")
  * a menu bar (apple menu, app menus, Window menu, user name, clock)
  * a Dock (Terminal, Files, TextEdit) and draggable / resizable windows with
    close / minimise / zoom buttons
  * Terminal  - the real Terminal class from main.py (same users, same ./home
                folder, same security rules); ANSI colours, history, masked
                password prompts
  * Files     - browse, open, create, rename and delete inside your home folder
  * TextEdit  - simple text editor; the `edit` command opens it too
  * dark / light appearance, several wallpapers

Security: Files and TextEdit use the same folder boundary as the terminal
(Terminal._inside_boundary: users stay in their own home, root stays in ./home,
symlinks cannot escape). Plugins and `run` scripts still execute inside this
program with full access to the computer - they are not sandboxed.

Needs Python's tkinter (installed: brew install python-tk@3.14).
(The macOS system Python, /usr/bin/python3, already includes it.)
"""
import builtins
import collections
import concurrent.futures
import contextlib
import hashlib
import io
import json
import math
import os
import queue
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
import traceback
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)                      # Terminal keeps its ./home folder next to main.py
if HERE not in sys.path:
    sys.path.insert(0, HERE)

if __name__ == "__main__":          # `python gui.py` = `python main.py --gui`: main.py stays the only entry point
    import main as _entry
    sys.exit(_entry.main(["--gui"] + sys.argv[1:]))

try:
    import tkinter as tk
    from tkinter import font as tkfont
except ImportError as _e:
    raise ImportError(
        "the desktop needs Python's tkinter, which this Python was built without.\n"
        "  Homebrew Python:  brew install python-tk@3.14   (match your Python version)\n"
        "  or run it with the macOS system Python:  /usr/bin/python3 main.py") from _e

import main as core                 # main.py: Terminal, KEY_POOL, ... (the SAME module that started us)

# ---- languages (v1.05): every label text goes through core.tr (the table in main.py); unknown text stays English
_LANG = {"fn": lambda: "en"}


def _label_text(kw):
    text = kw.get("text")
    if isinstance(text, str) and text:
        try:
            kw["text"] = core.tr(text, _LANG["fn"]())
        except Exception:
            pass


_label_init_orig = tk.Label.__init__
_label_cfg_orig = tk.Label.configure


def _label_init(self, master=None, cnf={}, **kw):
    _label_text(kw)
    _label_init_orig(self, master, cnf, **kw)


def _label_configure(self, cnf=None, **kw):
    _label_text(kw)
    return _label_cfg_orig(self, cnf, **kw)


tk.Label.__init__ = _label_init
tk.Label.configure = _label_configure
tk.Label.config = _label_configure

APP_TITLE = "TerminalOS"
POLL_MS = 20
MAX_LINES = 2000                    # fewer lines = faster re-wrapping when a Terminal window is resized
MASK_CHAR = "•"
MENU_H = 26
TITLE_H = 28
DOCK_RESERVE = 100                  # bottom space kept free when a window is zoomed
MAX_EDIT_BYTES = 2_000_000
# commands a plugin app may NOT run in its temporary permission shell (identity, privileges, boot files, the desktop itself)
TEMP_SHELL_DENIED = {"login", "logout", "exit", "root", "rootpw", "admin", "boot", "usermod", "purge", "gui",
                     "edit", "sandbox", "clear", "factory", "host"}
TEXT_ONLY_COMMANDS = {"desktop"}    # the text-mode desktop plugin; pointless inside this GUI
_EOF = object()

# --- terminal colour themes (also used for the Files / TextEdit content areas)
TERM_THEMES = {
    "dark": dict(bg="#1e1e1e", fg="#d4d4d4", entry_bg="#2b2b2b", select="#264f78",
                 cursor="#ffffff", prompt="#6a9955", ansi=[
                     "#1e1e1e", "#f14c4c", "#23d18b", "#e5e510",
                     "#3b8eea", "#d670d6", "#29b8db", "#e5e5e5",
                     "#808080", "#f14c4c", "#23d18b", "#f5f543",
                     "#3b8eea", "#d670d6", "#29b8db", "#ffffff"]),
    "light": dict(bg="#ffffff", fg="#1e1e1e", entry_bg="#f0f0f0", select="#add6ff",
                  cursor="#000000", prompt="#007a3d", ansi=[
                      "#000000", "#cd3131", "#00a050", "#949800",
                      "#0451a5", "#bc05bc", "#0598bc", "#555555",
                      "#666666", "#cd3131", "#14a014", "#b5ba00",
                      "#0451a5", "#bc05bc", "#0598bc", "#a5a5a5"]),
}

# --- desktop chrome colours (menu bar, window title bars, dialogs, dock)
CHROME = {
    "dark": dict(menubar="#2b2b30", menu_fg="#f2f2f2", title_active="#3c3c42",
                 title_inactive="#2d2d31", title_fg="#ececec", title_dim="#8e8e93",
                 border="#55555c", panel="#2c2c30", panel_fg="#f2f2f2", sub_fg="#a0a0a8",
                 accent="#0a84ff", accent_fg="#ffffff", btn="#4a4a50", btn_fg="#ffffff",
                 dock="#3a3a40", field="#1e1e22", error="#ff6b6b"),
    "light": dict(menubar="#ececf0", menu_fg="#1c1c1e", title_active="#e6e6ea",
                  title_inactive="#f3f3f5", title_fg="#1c1c1e", title_dim="#8e8e93",
                  border="#b8b8c0", panel="#f4f4f8", panel_fg="#1c1c1e", sub_fg="#5c5c64",
                  accent="#007aff", accent_fg="#ffffff", btn="#d8d8de", btn_fg="#1c1c1e",
                  dock="#d4d4dc", field="#ffffff", error="#d32f2f"),
}

WALLPAPERS = [("#141e30", "#243b55"), ("#41295a", "#2f0743"), ("#355c7d", "#c06c84"),
              ("#0f2027", "#2c5364"), ("#134e5e", "#71b280"),
              ("#0f0c29", "#302b63"), ("#2b5876", "#4e4376"), ("#ff512f", "#dd2476"),
              ("#1d976c", "#93f9b9"), ("#232526", "#414345"), ("#614385", "#516395"),
              ("#3a1c71", "#d76d77"), ("#0575e6", "#021b79"), ("#cc2b5e", "#753a88"),
              ("#42275a", "#734b6d"), ("#1f4037", "#99f2c8")]       # built-in gradients; users add pictures too
WALLPAPER_EXTS = (".png", ".gif", ".jpg", ".jpeg", ".heic", ".bmp", ".tiff", ".tif", ".webp")
MAX_WALLPAPER_FILES = 60
THUMB_W, THUMB_H = 72, 45
PHOTOS_CACHE = ".photos_cache"       # per user, in their home: thumbnails and scaled copies made for Photos
PHOTO_SKIP_DIRS = {"venv", "__pycache__", "node_modules", "site-packages"}
PREFS_FILE = ".desktop.json"         # per user, in their home: appearance + wallpaper choice
WALLPAPER_CACHE = ".wallpaper_cache"  # per user, in their home: resized copies made for the screen
AVATAR_COLORS = ["#ff6b6b", "#feca57", "#48dbfb", "#1dd1a1", "#a29bfe", "#ff9ff3", "#54a0ff"]
DOCK_APPS = ["Terminal", "Browser", "Files", "TextEdit", "Settings"]
# 🍊 (emoji) as the "Apple menu" icon. Old Tk 8.5 cannot draw emoji, so fall back to a plain glyph there.
APPLE_ICON = "\U0001F34A" if tk.TkVersion >= 8.6 else "\u25c6"

CSI_RE = re.compile(r"\x1b\[([0-9;?]*)([A-Za-z])")
CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")     # keeps \t and \n


# ------------------------------------------------------------------- helpers
def _prune_cache(cache_dir, keep=40):
    try:
        files = sorted((os.path.getmtime(os.path.join(cache_dir, f)), f) for f in os.listdir(cache_dir)
                       if f.endswith(".png"))
        for _, name in files[:-keep]:
            os.remove(os.path.join(cache_dir, name))
    except OSError:
        pass


def prepare_picture(path, tw, th, cache_dir, fit=False, keep=40):
    """Make a picture Tk can show, scaled to COVER tw x th and cropped to exactly that size (fit=True: scaled to fit
    INSIDE tw x th, never enlarged, not cropped).
    Runs on a helper thread (never the GUI thread): resizing a 4K photo takes a while.
    macOS: the system tool `sips` converts jpg / heic / webp / tiff ... and resizes, writing a PNG to the
    user's cache folder (the path always starts with '/', so it can never be read as an option).
    Elsewhere a PNG / GIF is used as it is. Returns a file path, or None if it cannot be used."""
    ext = os.path.splitext(path)[1].lower()
    sips = shutil.which("sips")
    if sips:
        try:
            st = os.stat(path)
            key = hashlib.sha1(("%s|%s|%s|%dx%d|%s" % (path, st.st_mtime_ns, st.st_size, tw, th, fit)).encode()).hexdigest()[:20]
            out = os.path.join(cache_dir, key + ".png")
            if os.path.exists(out):
                return out
            os.makedirs(cache_dir, mode=0o700, exist_ok=True)
            info = subprocess.run([sips, "-g", "pixelWidth", "-g", "pixelHeight", path],
                                  capture_output=True, text=True, timeout=20)
            iw = int(re.search(r"pixelWidth:\s*(\d+)", info.stdout).group(1))
            ih = int(re.search(r"pixelHeight:\s*(\d+)", info.stdout).group(1))
            if fit:
                scale = min(tw / float(iw), th / float(ih), 1.0)
                cw, ch = max(1, int(iw * scale)), max(1, int(ih * scale))
                args = [sips, "-s", "format", "png", "--resampleHeightWidth", str(ch), str(cw), path, "--out", out]
            else:
                scale = max(tw / float(iw), th / float(ih))
                cw, ch = max(tw, int(math.ceil(iw * scale))), max(th, int(math.ceil(ih * scale)))
                args = [sips, "-s", "format", "png", "--resampleHeightWidth", str(ch), str(cw),
                        "--cropToHeightWidth", str(th), str(tw), path, "--out", out]
            done = subprocess.run(args, capture_output=True, text=True, timeout=60)
            if done.returncode == 0 and os.path.exists(out):
                _prune_cache(cache_dir, keep)
                return out
        except (OSError, ValueError, AttributeError, subprocess.SubprocessError):
            pass
    return path if ext in (".png", ".gif") else None


def lerp_color(a, b, t):
    a, b = a.lstrip("#"), b.lstrip("#")
    ca = [int(a[i:i + 2], 16) for i in (0, 2, 4)]
    cb = [int(b[i:i + 2], 16) for i in (0, 2, 4)]
    return "#%02x%02x%02x" % tuple(int(x + (y - x) * t) for x, y in zip(ca, cb))


def rrect(cv, x1, y1, x2, y2, r=12, **kw):
    pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2,
           x2 - r, y2, x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
    return cv.create_polygon(pts, smooth=True, **kw)


def valid_entry_name(name):
    """A single file/folder name: no path separators, not '.'/'..', sane length."""
    return (isinstance(name, str) and 0 < len(name) <= 255 and name not in (".", "..")
            and "/" not in name and os.sep not in name and "\x00" not in name)


def human_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n} B" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0


def on_gui_thread():
    """Tk (and every GUI app) runs on the main thread; the shell runs on the worker thread."""
    return threading.current_thread() is threading.main_thread()


# ---------------------------------------------------------------- stream glue
class GuiStream(io.TextIOBase):
    """Replaces sys.stdout / stderr / __stdout__ / __stdin__ while the GUI runs."""

    def __init__(self, app):
        self.app = app

    def write(self, text):
        if text:
            sess = self.app.session_of_current_thread()
            if sess is not None:                     # a temporary permission shell is running on this thread
                if sess.recording:
                    sess.text.append(str(text))
                self.app.events.put(("tout", sess, str(text)))
            else:
                self.app.events.put(("out", str(text)))
        return len(text)

    def flush(self):
        pass

    def isatty(self):
        return False

    def readline(self, size=-1):
        # used by the pm confirmation prompt, which reads sys.__stdin__ directly
        try:
            return self.app.read_line("") + "\n"
        except EOFError:
            return ""


class GuiTerminal(core.Terminal):
    """The desktop's layer over the Terminal that main.py created.

    attach() puts the few commands that cannot work in a window (clear, logout, exit, edit, gui) on
    top of an EXISTING Terminal; detach() restores it, so the text shell carries on as it was."""

    _LAYERED = ("clear", "logout", "exit", "edit", "gui")

    @classmethod
    def attach(cls, term, app):
        if isinstance(term, cls):
            raise RuntimeError("the desktop is already attached to this Terminal")
        term._plain_commands = {n: term.commands[n] for n in cls._LAYERED if n in term.commands}
        term._plain_apps_hook = term.on_apps_changed
        term.__class__ = cls                       # same object, same users / plugins / session
        term.app = app
        term.desktop_active = True
        term._plain_launch_hook = term.on_launch_app
        term.on_launch_app = lambda name: app.events.put(("call", lambda: app.launch_plugin_app(name)))
        for name in cls._LAYERED:
            term.commands[name] = getattr(term, "_cmd_" + name)
        # plugins may register / lose GUI apps from the worker thread: refresh the Dock on the GUI thread
        term.on_apps_changed = lambda: app.events.put(("call", app.apps_changed))
        term.on_permission_prompt = lambda title, lines: cls._permission_dialog(app, title, lines)
        return term

    @staticmethod
    def _permission_dialog(app, title, lines):
        """A sandboxed plugin asks for permissions (shell thread): Allow / Deny in a dialog on the GUI thread."""
        done, box = threading.Event(), []

        def show():
            try:
                button, _ = app.dialog("Plugin permissions", title + "\n\n" + "\n".join(lines), buttons=("Deny", "Allow"))
                box.append(button == "Allow")
            finally:
                done.set()
        app.events.put(("call", show))
        done.wait(600)
        return box[0] if box else False

    def detach(self):
        self.commands.update(self._plain_commands)
        self.on_apps_changed = self._plain_apps_hook
        self.on_launch_app = self._plain_launch_hook
        self.on_permission_prompt = None
        self.desktop_active = False
        self.__class__ = core.Terminal

    def _cmd_gui(self, args):
        print("gui: you are already in the desktop.")

    def _cmd_clear(self, args):
        self.app.events.put(("clear",))

    def _end_session(self, name, super_fn, args):
        if not self.app.confirm_discard_from_worker():
            print(f"{name}: cancelled (unsaved TextEdit changes).")
            return
        super_fn(args)
        if on_gui_thread():
            self.app.force_logout()      # the shell loop is blocked waiting for input: wake it up

    def _cmd_logout(self, args):
        self._end_session("logout", super()._cmd_logout, args)

    def _cmd_exit(self, args):
        self._end_session("exit", super()._cmd_exit, args)

    def _cmd_edit(self, args):
        if on_gui_thread():
            print("edit: not available from a GUI app (it needs the shell). Use TextEdit instead.")
            return
        if len(args) < 1:
            print("usage: edit <file>")
            return
        target = self._resolve(args[0])
        if target is None:
            return
        existing = ""
        if os.path.isdir(target):
            print("edit: is a directory")
            return
        if os.path.exists(target):
            try:
                with open(target, "r", encoding="utf-8") as f:
                    existing = f.read()
            except (OSError, UnicodeDecodeError) as e:
                print(f"edit: {getattr(e, 'strerror', None) or e}")
                return
        reply = queue.Queue()
        self.app.events.put(("edit", target, existing, reply))
        while True:                              # wait for Save / close
            try:
                kind, text = reply.get(timeout=0.2)
                break
            except queue.Empty:
                if self.app.closing:
                    kind, text = "cancel", None
                    break
        if kind != "save":
            print("edit: cancelled, nothing written.")
            return
        old_size = os.path.getsize(target) if os.path.isfile(target) else 0
        if not self.app.term._write_allowed(target, len(text.encode("utf-8")) - old_size, "edit"):
            return
        try:
            with open(target, "w", encoding="utf-8") as f:
                f.write(text)
        except OSError as e:
            print(f"edit: {e.strerror}")
            return
        print(f"Saved {len(text.splitlines())} line(s) to {target}.")

    def _make_register_command(self, label, registered_names, source=None):
        base = super()._make_register_command(label, registered_names, source)

        def register_command(name, handler, help_text=None):
            if isinstance(name, str) and name.lower() in TEXT_ONLY_COMMANDS:
                command = name.lower()

                def unavailable(args):
                    print(f"{command}: that is the text-mode desktop. You are already in the "
                          f"graphical desktop; use the Dock instead.")
                handler = unavailable
            base(name, handler, help_text)
        return register_command


class ShellSession:
    """One temporary permission shell: a plugin app asked to run a command and the person answers
    its questions in their own small Terminal window (see DesktopApp.run_in_temp_shell)."""

    def __init__(self, owner, line, on_done, interactive=False, reason="", suggest=""):
        self.owner, self.line, self.on_done = owner, line, on_done
        self.interactive = interactive    # True: a whole shell the person types in (win.open_shell)
        self.reason, self.suggest = reason, suggest
        self.cwd = None                   # this shell's own current folder (interactive only)
        self.lines = queue.Queue()        # window -> worker thread (what the person types)
        self.text = []                    # what the approved command printed (handed to on_done)
        self.recording = False
        self.finished = False
        self.window = None
        self.view = None


# ------------------------------------------------------------- terminal view
class TerminalView(tk.Frame):
    """Scrolling output area + prompt/entry bar. Talks to the worker via app.lines."""

    def __init__(self, master, app, session=None):
        super().__init__(master)
        self.app = app
        self.lines = session.lines if session is not None else app.lines   # where typed lines go
        self.pending = None              # (prompt, masked) while the worker waits for input
        self.history, self.hist_pos = [], 0
        self.fg, self.bold = None, False

        self.bar = tk.Frame(self)
        self.bar.pack(side="bottom", fill="x")
        self.prompt_label = tk.Label(self.bar, text="", font=app.mono, anchor="w")
        self.prompt_label.pack(side="left", padx=(8, 0), pady=6)
        self.entry = tk.Entry(self.bar, font=app.mono, relief="flat", borderwidth=0,
                              highlightthickness=0, state="disabled")
        self.entry.pack(side="left", fill="x", expand=True, padx=(0, 8), pady=6, ipady=3)
        body = tk.Frame(self)
        body.pack(side="top", fill="both", expand=True)
        self.scroll = tk.Scrollbar(body)
        self.scroll.pack(side="right", fill="y")
        self.out = tk.Text(body, wrap="word", font=app.mono, borderwidth=0, padx=10, pady=8,
                           yscrollcommand=self.scroll.set, state="disabled", cursor="arrow",
                           takefocus=0, height=4, width=20)
        self.out.pack(side="left", fill="both", expand=True)
        self.scroll.config(command=self.out.yview)

        self.entry.bind("<Return>", self.submit)
        self.entry.bind("<Up>", lambda e: self.recall(-1))
        self.entry.bind("<Down>", lambda e: self.recall(1))
        self.entry.bind("<Control-d>", self.send_eof)
        self.out.bind("<ButtonRelease-1>", self._after_click)
        self.apply_theme()

    def apply_theme(self):
        t = TERM_THEMES[self.app.theme]
        for w in (self.bar, self.prompt_label):
            w.configure(bg=t["entry_bg"])
        self.configure(bg=t["bg"])
        self.prompt_label.configure(fg=t["prompt"])
        self.entry.configure(bg=t["entry_bg"], fg=t["fg"], insertbackground=t["cursor"],
                             selectbackground=t["select"], disabledbackground=t["entry_bg"],
                             disabledforeground=t["entry_bg"])
        self.out.configure(bg=t["bg"], fg=t["fg"], selectbackground=t["select"],
                           inactiveselectbackground=t["select"])
        for i, colour in enumerate(t["ansi"]):
            self.out.tag_configure(f"fg{i}", foreground=colour)
        self.out.tag_configure("bold", font=self.app.mono_bold)

    # ---- output
    def clear(self):
        self.out.configure(state="normal")
        self.out.delete("1.0", "end")
        self.out.configure(state="disabled")
        return "break"

    def feed_output(self, text):
        pos = 0
        for m in CSI_RE.finditer(text):
            self._emit(text[pos:m.start()])
            self._csi(m.group(1), m.group(2))
            pos = m.end()
        self._emit(text[pos:])

    def _csi(self, params, command):
        if command == "m":
            codes = [int(p) for p in params.replace("?", "").split(";") if p.isdigit()] or [0]
            i = 0
            while i < len(codes):
                c = codes[i]
                if c == 0:
                    self.fg, self.bold = None, False
                elif c == 1:
                    self.bold = True
                elif c == 22:
                    self.bold = False
                elif 30 <= c <= 37:
                    self.fg = c - 30
                elif 90 <= c <= 97:
                    self.fg = c - 90 + 8
                elif c == 39:
                    self.fg = None
                elif c in (38, 48):              # extended colours: skip their arguments
                    i += 2 if i + 1 < len(codes) and codes[i + 1] == 5 else 4
                i += 1
        elif command == "J":
            self.clear()
        # cursor movement, erase-line, save/restore cursor, ... are ignored

    def _emit(self, chunk):
        chunk = CTRL_RE.sub("", chunk.replace("\r\n", "\n"))
        if not chunk:
            return
        tags = []
        if self.fg is not None:
            tags.append(f"fg{self.fg}")
        if self.bold:
            tags.append("bold")
        at_bottom = self.out.yview()[1] >= 0.999
        self.out.configure(state="normal")
        self.out.insert("end", chunk, tuple(tags))
        lines = int(self.out.index("end-1c").split(".")[0])
        if lines > MAX_LINES:
            self.out.delete("1.0", f"{lines - MAX_LINES}.0")
        self.out.configure(state="disabled")
        if at_bottom:
            self.out.see("end")

    def transcript(self):
        return self.out.get("1.0", "end-1c")

    # ---- input
    def show_prompt(self, prompt, masked, disabled=False):
        self.pending = None if disabled else (prompt, masked)
        self.prompt_label.configure(text=(prompt if prompt else ("› " if not disabled else "")))
        self.entry.configure(state="disabled" if disabled else "normal",
                             show=MASK_CHAR if masked else "")
        if not disabled:
            self.entry.delete(0, "end")
            self.entry.focus_set()
        self.hist_pos = len(self.history)

    def focus_entry(self):
        if self.pending is not None:
            self.entry.focus_set()

    def _after_click(self, event):
        try:
            self.out.index("sel.first")
        except tk.TclError:
            self.focus_entry()               # plain click: go back to typing

    def submit(self, event=None):
        if self.pending is None:
            return "break"
        prompt, masked = self.pending
        text = self.entry.get()
        self.entry.delete(0, "end")
        self.pending = None
        self.entry.configure(state="disabled", show="")
        self.feed_output(prompt + ("" if masked else text) + "\n")
        if text.strip() and not masked:
            self.history.append(text)
        self.lines.put(text)
        return "break"

    def inject(self, text):
        """Type a line into the shell on the user's behalf (only if it is waiting at a prompt)."""
        if self.pending is None:
            return False
        prompt, masked = self.pending
        self.pending = None
        self.entry.configure(state="disabled", show="")
        self.feed_output(prompt + text + "\n")
        self.history.append(text)
        self.lines.put(text)
        return True

    def send_eof(self, event=None):
        if self.pending is not None and not self.entry.get():
            prompt, _ = self.pending
            self.pending = None
            self.entry.configure(state="disabled", show="")
            self.feed_output(prompt + "^D\n")
            self.lines.put(_EOF)
        return "break"

    def recall(self, step):
        if self.pending is None or self.pending[1] or not self.history:
            return "break"
        self.hist_pos = max(0, min(len(self.history), self.hist_pos + step))
        self.entry.delete(0, "end")
        if self.hist_pos < len(self.history):
            self.entry.insert(0, self.history[self.hist_pos])
        return "break"

    def copy(self):
        try:
            text = self.out.get("sel.first", "sel.last")
        except tk.TclError:
            return
        self.clipboard_clear()
        self.clipboard_append(text)

    def paste(self):
        if self.pending is None:
            return
        try:
            clip = self.clipboard_get()
        except tk.TclError:
            return
        self.entry.insert("insert", clip.splitlines()[0] if clip else "")


# ------------------------------------------------------------------- windows
class Window(tk.Frame):
    """A draggable, resizable window with macOS-style traffic lights."""
    app_name = "Window"
    min_w, min_h = 360, 220

    def __init__(self, app, title, w, h, x, y):
        super().__init__(app.root, borderwidth=0, highlightthickness=1)
        self.app = app
        self.title_text = title
        self.shown = False
        self.zoomed = False
        self._prev = None
        self._hover = False
        self._off = (0, 0)
        dw, dh = app.desk_size()
        w, h = min(w, dw - 40), min(h, dh - MENU_H - DOCK_RESERVE)
        self.geo = [max(0, min(x, dw - w)), max(MENU_H, min(y, dh - h - 20)), w, h]
        self._geo_job = None
        self.bar = tk.Canvas(self, height=TITLE_H, highlightthickness=0)
        self.bar.pack(side="top", fill="x")
        self.body = tk.Frame(self, borderwidth=0)
        self.body.pack(side="top", fill="both", expand=True)
        self.grip = tk.Label(self, text="◢", font=("Helvetica", 9))
        self.grip.place(relx=1.0, rely=1.0, anchor="se")
        self.bar.bind("<Configure>", lambda e: self.draw_bar())
        self.bar.bind("<ButtonPress-1>", self._press)
        self.bar.bind("<B1-Motion>", self._drag)
        self.bar.bind("<Double-Button-1>", lambda e: self.toggle_zoom())
        self.grip.bind("<ButtonPress-1>", lambda e: self.app.activate(self))
        self.grip.bind("<B1-Motion>", self._resize)
        self._dots, self._glyphs = [], []
        for tag, fn in (("close", self.close), ("min", self.hide), ("zoom", self.toggle_zoom)):
            self.bar.tag_bind(tag, "<Button-1>", lambda e, fn=fn: self._light_click(fn))
            self.bar.tag_bind(tag, "<Enter>", lambda e: self._set_hover(True))
            self.bar.tag_bind(tag, "<Leave>", lambda e: self._set_hover(False))

    # ---- appearance
    def apply_theme(self):
        c = CHROME[self.app.theme]
        self.configure(highlightbackground=c["border"], highlightcolor=c["border"],
                       bg=c["panel"])
        self.grip.configure(bg=c["panel"], fg=c["title_dim"])
        self.draw_bar()
        self.apply_content_theme()

    def apply_content_theme(self):
        pass

    def _light_click(self, fn):
        """A traffic-light click. The action runs a moment LATER, not inside this click event:
        closing destroys the very canvas that is still dispatching the event, and a double click must
        not act on a window that is already gone."""
        def run():
            if self.winfo_exists():
                fn()
        self.after(1, run)
        return "break"

    def _set_hover(self, flag):
        """Hovering only recolours the existing items. It must NOT delete and recreate them: that makes
        Tk send new Enter/Leave events for the items under the pointer, which called this again, an
        endless redraw loop that froze the desktop while the pointer sat on the buttons."""
        if flag == self._hover or not self.winfo_exists():
            return
        self._hover = flag
        self._paint_lights()

    def _paint_lights(self):
        active = self.app.active is self
        try:
            for item, colour in self._dots:
                self.bar.itemconfigure(item, fill=colour if active or self._hover else "#6b6b70")
            for item in self._glyphs:
                self.bar.itemconfigure(item, state="normal" if self._hover else "hidden")
        except tk.TclError:
            pass

    def draw_bar(self):
        c = CHROME[self.app.theme]
        active = self.app.active is self
        self.bar.configure(bg=c["title_active"] if active else c["title_inactive"])
        self.bar.delete("all")
        w = self.bar.winfo_width()
        mid = TITLE_H // 2
        lights = (("close", "#ff5f57", "×"), ("min", "#febc2e", "−"),
                  ("zoom", "#28c840", "+"))
        self._dots, self._glyphs = [], []
        for i, (tag, colour, glyph) in enumerate(lights):
            cx = 16 + i * 20
            self._dots.append((self.bar.create_oval(cx - 6, mid - 6, cx + 6, mid + 6, tags=tag,
                                                    fill=colour, outline=""), colour))
            self._glyphs.append(self.bar.create_text(cx, mid, text=glyph, tags=tag, fill="#4a0000",
                                                     font=("Helvetica", 9, "bold"), state="hidden"))
        self._paint_lights()
        self.bar.create_text(w // 2, mid, text=self.title_text, tags="title",
                             fill=c["title_fg"] if active else c["title_dim"],
                             font=("Helvetica", 12, "bold" if active else "normal"))

    def set_title(self, text):
        self.title_text = text
        self.draw_bar()

    # ---- geometry
    def _apply_geo(self):
        x, y, w, h = self.geo
        self.place(x=x, y=y, width=w, height=h)

    def _apply_geo_soon(self):
        """Dragging / resizing sends many events per frame: place the window once per idle moment, not once per
        event (re-wrapping a big Terminal for every mouse pixel made the desktop feel frozen)."""
        if self._geo_job is None:
            self._geo_job = self.after_idle(self._flush_geo)

    def _flush_geo(self):
        self._geo_job = None
        if self.winfo_exists() and self.shown:
            self._apply_geo()

    def _press(self, event):
        if not self.winfo_exists() or not self.shown:
            return
        self.app.activate(self)
        self._off = (event.x_root - self.winfo_x(), event.y_root - self.winfo_y())

    def _drag(self, event):
        if self.zoomed:
            return
        dw, dh = self.app.desk_size()
        x = event.x_root - self._off[0]
        y = event.y_root - self._off[1]
        self.geo[0] = max(-self.geo[2] + 90, min(x, dw - 90))
        self.geo[1] = max(MENU_H, min(y, dh - TITLE_H))
        self._apply_geo_soon()

    def _resize(self, event):
        if self.zoomed:
            return
        w = max(self.min_w, event.x_root - self.winfo_rootx())
        h = max(self.min_h, event.y_root - self.winfo_rooty())
        self.geo[2], self.geo[3] = w, h
        self._apply_geo_soon()

    def toggle_zoom(self):
        dw, dh = self.app.desk_size()
        if self.zoomed:
            self.geo = list(self._prev)
            self.zoomed = False
        else:
            self._prev = list(self.geo)
            self.geo = [0, MENU_H, dw, max(self.min_h, dh - MENU_H - DOCK_RESERVE)]
            self.zoomed = True
        if self.shown:
            self._apply_geo()

    def keep_in_desktop(self):
        dw, dh = self.app.desk_size()
        if self.zoomed:
            self.geo = [0, MENU_H, dw, max(self.min_h, dh - MENU_H - DOCK_RESERVE)]
        else:
            self.geo[0] = max(-self.geo[2] + 90, min(self.geo[0], dw - 90))
            self.geo[1] = max(MENU_H, min(self.geo[1], dh - TITLE_H))
        if self.shown:
            self._apply_geo()

    # ---- state
    def show(self):
        self.shown = True
        self._apply_geo()
        self.app.activate(self)

    def hide(self):
        self.shown = False
        self.place_forget()
        self.app.window_hidden(self)

    def close(self):
        self.destroy_window()

    def destroy_window(self):
        self.shown = False
        self.app.window_closed(self)
        self.destroy()

    def menus(self):
        return []

    def walk(self, widget=None):
        widget = widget or self
        for child in widget.winfo_children():
            yield child
            for sub in self.walk(child):
                yield sub


class TerminalWindow(Window):
    app_name = "Terminal"

    def __init__(self, app):
        super().__init__(app, "Terminal", 800, 480, 120, 70)
        self.view = TerminalView(self.body, app)
        self.view.pack(fill="both", expand=True)
        self.apply_theme()

    def apply_content_theme(self):
        if hasattr(self, "view"):
            self.view.apply_theme()

    def close(self):
        self.hide()                      # the shell session lives on; reopen from the Dock

    def menus(self):
        a = self.app
        return [("Shell", [("Clear Screen", self.view.clear),
                           ("Save Transcript...", a.save_transcript)]),
                ("Edit", [("Copy", self.view.copy), ("Paste", self.view.paste)]),
                ("View", [("Larger Font", lambda: a.zoom(1)),
                          ("Smaller Font", lambda: a.zoom(-1))])]


class TempShellWindow(Window):
    """Temporary Terminal opened when a plugin app needs the person's permission or input
    (an installer, `pm flash`, ...). It names the app, shows the exact command, and the person answers here."""
    app_name = "Permission"

    def __init__(self, app, session):
        super().__init__(app, ("Temporary shell — %s (plugin)" if session.interactive else
                               "Permission needed — %s (plugin)") % session.owner, 680, 340, 200, 140)
        self.session = session
        self.view = TerminalView(self.body, app, session)
        self.view.pack(fill="both", expand=True)
        self.apply_theme()

    def apply_content_theme(self):
        if hasattr(self, "view"):
            self.view.apply_theme()

    def menus(self):
        return [("Shell", [("Close", self.close)]),
                ("Edit", [("Copy", self.view.copy), ("Paste", self.view.paste)])]

    def destroy_window(self):
        if not self.session.finished:            # closing the window = cancel (the worker sees end of input)
            for _ in range(3):
                self.session.lines.put(_EOF)
        super().destroy_window()


def tool_button(parent, text, command):
    lab = tk.Label(parent, text=text, padx=10, pady=3, cursor="hand2")
    lab._tool = True
    lab.bind("<Button-1>", lambda e: command())
    return lab


class FilesWindow(Window):
    app_name = "Files"

    def __init__(self, app):
        super().__init__(app, "Files", 640, 420, 190, 110)
        self.show_hidden = False
        self.hist = []
        self.entries = []                           # (name, is_dir) parallel to the listbox rows
        self.disk = "user"                          # "user" (own home) | "shared" (the virtual NAS) | "all" (administrators)
        root = app.boundary_root()
        self.path = root

        tools = tk.Frame(self.body)
        tools.pack(side="top", fill="x", padx=6, pady=6)
        self.tools = tools
        self.disk_buttons = {}
        for key, text in (("user", "User"), ("shared", "Shared"), ("all", "All")):
            if key == "all" and not app.term.can_administer():
                continue
            b = tool_button(tools, text, lambda k=key: self.switch_disk(k))
            b.pack(side="left", padx=(0, 4))
            self.disk_buttons[key] = b
        for text, cmd in (("◀", self.go_back), ("▲ Up", self.go_up),
                          ("New Folder", self.new_folder), ("New File", self.new_file),
                          ("Rename", self.rename), ("Delete", self.delete),
                          ("Trash", self.show_trash), ("Versions", self.show_versions),
                          ("Refresh", self.refresh)):
            tool_button(tools, text, cmd).pack(side="left", padx=(0, 4))
        self.path_label = tk.Label(self.body, text="", anchor="w", padx=8)
        self.path_label.pack(side="top", fill="x")
        self.status = tk.Label(self.body, text="", anchor="w", padx=8)
        self.status.pack(side="bottom", fill="x", pady=(0, 4))
        frame = tk.Frame(self.body)
        frame.pack(side="top", fill="both", expand=True, padx=6, pady=(4, 4))
        sb = tk.Scrollbar(frame)
        sb.pack(side="right", fill="y")
        self.listbox = tk.Listbox(frame, font=app.mono, activestyle="none", borderwidth=0,
                                  highlightthickness=0, exportselection=False,
                                  yscrollcommand=sb.set, width=10, height=4)
        self.listbox.pack(side="left", fill="both", expand=True)
        sb.config(command=self.listbox.yview)
        self.listbox.bind("<Double-Button-1>", lambda e: self.open_selected())
        self.listbox.bind("<Return>", lambda e: self.open_selected())
        self.listbox.bind("<BackSpace>", lambda e: self.go_up())
        self.apply_theme()
        self.refresh()

    # ---- theme
    def apply_content_theme(self):
        if not hasattr(self, "listbox"):
            return
        t, c = TERM_THEMES[self.app.theme], CHROME[self.app.theme]
        self.body.configure(bg=c["panel"])
        self.tools.configure(bg=c["panel"])
        for w in (self.path_label, self.status):
            w.configure(bg=c["panel"], fg=c["sub_fg"])
        self.listbox.configure(bg=t["bg"], fg=t["fg"], selectbackground=c["accent"],
                               selectforeground=c["accent_fg"])
        for w in self.tools.winfo_children():
            w.configure(bg=c["btn"], fg=c["btn_fg"])

    # ---- model
    def disk_root(self):
        return self.app.term.disk_root(self.disk)

    def _inside(self, path):
        return self.app.term.disk_allows(self.disk, path)

    def show_trash(self):
        if self.disk != "shared":
            self.app.alert("Trash", "The Trash belongs to the Shared disk. Switch to Shared first.")
            return
        self.app._new_window(TrashWindow(self.app, self.refresh))

    def show_versions(self):
        sel = self.selected()
        if self.disk != "shared" or not sel or sel[1]:
            self.app.alert("Versions", "Select a file on the Shared disk to see its earlier versions.")
            return
        self.app._new_window(VersionsWindow(self.app, os.path.join(self.path, sel[0]), self.refresh))

    def switch_disk(self, disk):
        root = self.app.term.disk_root(disk)
        if root is None:
            return
        self.disk, self.hist, self.path = disk, [], root
        self.refresh()

    def display_path(self):
        root = self.disk_root()
        if not root:
            return ""
        rel = os.path.relpath(self.path, root)
        label = {"user": "~", "shared": "Shared", "all": "All"}[self.disk]
        return label if rel == "." else label + "/" + rel

    def refresh(self):
        root = self.disk_root()
        if not root or not self._inside(self.path) or not os.path.isdir(self.path):
            self.path = root or self.path
        rows, entries = [], []
        try:
            items = list(os.scandir(self.path))
        except OSError as e:
            items = []
            self.status.configure(text=f"Cannot read folder: {e.strerror}")
        listing = []
        for it in items:
            if it.name.startswith(".") and (not self.show_hidden or self.disk == "all"):
                continue
            if self.disk == "all" and os.path.realpath(self.path) == root and it.name not in self.app.term.users:
                continue
            try:
                is_link = it.is_symlink()
                is_dir = it.is_dir(follow_symlinks=False)
                st = it.stat(follow_symlinks=False)
                size, mtime = st.st_size, st.st_mtime
            except OSError:
                is_link, is_dir, size, mtime = False, False, 0, 0
            listing.append((not is_dir, it.name.lower(), it.name, is_dir, is_link, size, mtime))
        listing.sort()
        for _, _, name, is_dir, is_link, size, mtime in listing:
            shown = name + ("/" if is_dir else "") + ("@" if is_link else "")
            shown = shown if len(shown) <= 38 else shown[:35] + "..."
            icon = "▸" if is_dir else " "
            info = "" if is_dir else human_size(size)
            rows.append(f"{icon} {shown:<38} {info:>10}  {time.strftime('%Y-%m-%d %H:%M', time.localtime(mtime))}")
            entries.append((name, is_dir))
        self.entries = entries
        self.listbox.delete(0, "end")
        for r in rows:
            self.listbox.insert("end", r)
        self.path_label.configure(text=self.display_path())
        self.status.configure(text=f"{len(entries)} item(s)")
        self.set_title(f"Files — {self.display_path()}")

    def selected(self):
        sel = self.listbox.curselection()
        if not sel:
            return None
        return self.entries[sel[0]]

    # ---- navigation
    def navigate(self, path, remember=True):
        real = os.path.realpath(path)
        if not self._inside(real):
            self.app.alert("Access Denied", "That path is outside this disk.")
            return False
        if not os.path.isdir(real):
            return False
        if remember and real != self.path:
            self.hist.append(self.path)
        self.path = real
        self.refresh()
        return True

    def go_up(self):
        root = os.path.realpath(self.disk_root() or self.path)
        if os.path.realpath(self.path) != root:
            self.navigate(os.path.dirname(self.path))

    def go_back(self):
        while self.hist:
            prev = self.hist.pop()
            if os.path.isdir(prev) and self._inside(prev):
                self.navigate(prev, remember=False)
                return

    def go_home(self):
        self.navigate(self.disk_root() or self.path)

    def open_selected(self):
        sel = self.selected()
        if not sel:
            return
        name, is_dir = sel
        target = os.path.join(self.path, name)
        if is_dir:
            self.navigate(target)
        elif os.path.splitext(name)[1].lower() in WALLPAPER_EXTS:
            if self.disk == "user":
                self.app.open_in_photos(target)
            else:
                self.app.alert("Photos", "Copy the picture into your own folder to look at it in Photos.")
        else:
            self.app.open_in_textedit(target)

    # ---- file operations (all stay inside the boundary)
    def _ask_name(self, title, prompt, initial=""):
        name = self.app.ask_string(title, prompt, initial)
        if name is None:
            return None
        name = name.strip()
        if not valid_entry_name(name):
            self.app.alert(title, "That is not a valid name (no slashes, not '.' or '..').")
            return None
        return name

    def new_folder(self):
        name = self._ask_name("New Folder", "Folder name:")
        if name:
            self._do(lambda: os.mkdir(os.path.join(self.path, name)))

    def new_file(self):
        name = self._ask_name("New File", "File name:")
        if name:
            def make():
                with open(os.path.join(self.path, name), "x", encoding="utf-8"):
                    pass
            self._do(make)

    def rename(self):
        sel = self.selected()
        if not sel:
            return
        old = sel[0]
        if self._is_account_folder(old):
            self.app.alert("Rename", "An account folder cannot be renamed here (use the rename command).")
            return
        new = self._ask_name("Rename", f"New name for '{old}':", old)
        if not new or new == old:
            return
        dst = os.path.join(self.path, new)
        if os.path.lexists(dst):
            self.app.alert("Rename", f"'{new}' already exists.")
            return
        self._do(lambda: os.rename(os.path.join(self.path, old), dst))

    def delete(self):
        sel = self.selected()
        if not sel:
            return
        name, is_dir = sel
        target = os.path.join(self.path, name)
        if self._is_account_folder(name):
            self.app.alert("Delete", "An account folder cannot be deleted here.")
            return
        if not self._inside(self.path):
            return
        if not self.app.confirm("Delete", (f"Move '{name}' to the Trash of Shared?" if self.disk == "shared" else f"Delete '{name}'? This cannot be undone."), "Move to Trash" if self.disk == "shared" else "Delete"):
            return
        if self.app.term.nas_trash(target):
            self.refresh()
            return
        if os.path.islink(target) or not is_dir:
            self._do(lambda: os.remove(target))
        else:
            try:
                empty = not os.listdir(target)
            except OSError:
                empty = False
            if empty:
                self._do(lambda: os.rmdir(target))
            elif self.app.confirm("Delete folder", f"'{name}' is not empty. Delete it and everything "
                                                   f"inside it?", "Delete All"):
                self._do(lambda: shutil.rmtree(target))

    def _is_account_folder(self, name):
        return self.disk == "all" and os.path.realpath(self.path) == os.path.realpath(self.disk_root() or "")

    def _do(self, action):
        if not self._inside(self.path):
            return
        try:
            action()
        except OSError as e:
            self.app.alert("Files", f"Could not complete that: {e.strerror}")
        self.refresh()

    def menus(self):
        return [("File", [("Open", self.open_selected), None,
                          ("New Folder", self.new_folder), ("New File", self.new_file),
                          ("Rename...", self.rename), ("Delete...", self.delete)]),
                ("View", [("Show Hidden Files" if not self.show_hidden else "Hide Hidden Files",
                           self.toggle_hidden), ("Refresh", self.refresh)]),
                ("Go", [("Back", self.go_back), ("Enclosing Folder", self.go_up),
                        ("Home", self.go_home)])]

    def toggle_hidden(self):
        self.show_hidden = not self.show_hidden
        self.refresh()


class EditorWindow(Window):
    """TextEdit. With `reply` set it serves the terminal's `edit` command (Save / Cancel)."""
    app_name = "TextEdit"

    def __init__(self, app, path=None, content="", reply=None):
        super().__init__(app, "TextEdit", 660, 440, 230, 130)
        self.path = path
        self.reply = reply
        self.done = False
        tools = tk.Frame(self.body)
        tools.pack(side="top", fill="x", padx=6, pady=6)
        self.tools = tools
        if reply is None:
            buttons = (("New", self.new_doc), ("Open...", self.open_dialog),
                       ("Save", self.save), ("Save As...", self.save_as))
        else:
            buttons = (("Save", self.save), ("Cancel", self.close))
        for text, cmd in buttons:
            tool_button(tools, text, cmd).pack(side="left", padx=(0, 4))
        self.path_label = tk.Label(tools, text="", anchor="e")
        self.path_label.pack(side="right", fill="x", expand=True, padx=8)
        frame = tk.Frame(self.body)
        frame.pack(side="top", fill="both", expand=True)
        sb = tk.Scrollbar(frame)
        sb.pack(side="right", fill="y")
        self.text = tk.Text(frame, wrap="word", undo=True, font=app.mono, borderwidth=0,
                            padx=10, pady=8, yscrollcommand=sb.set, height=4, width=20)
        self.text.pack(side="left", fill="both", expand=True)
        sb.config(command=self.text.yview)
        self.text.insert("1.0", content)
        self.text.edit_reset()
        self.text.edit_modified(False)
        self.text.bind("<<Modified>>", lambda e: self._modified())
        self.apply_theme()
        self._refresh_title()

    def apply_content_theme(self):
        if not hasattr(self, "text"):
            return
        t, c = TERM_THEMES[self.app.theme], CHROME[self.app.theme]
        self.body.configure(bg=c["panel"])
        self.tools.configure(bg=c["panel"])
        self.path_label.configure(bg=c["panel"], fg=c["sub_fg"])
        self.text.configure(bg=t["bg"], fg=t["fg"], insertbackground=t["cursor"],
                            selectbackground=t["select"], inactiveselectbackground=t["select"])
        for w in self.tools.winfo_children():
            if getattr(w, "_tool", False):
                w.configure(bg=c["btn"], fg=c["btn_fg"])

    # ---- state
    def is_dirty(self):
        return self.reply is None and bool(self.text.edit_modified())

    def contents(self):
        return self.text.get("1.0", "end-1c")

    def _modified(self):
        self._refresh_title()

    def _refresh_title(self):
        name = os.path.basename(self.path) if self.path else "Untitled"
        self.set_title(name + (" — Edited" if self.is_dirty() else ""))
        shown = ""
        if self.path:
            root = self.app.boundary_root()
            nas = self.app.term.nas_root(create=False)
            real = os.path.realpath(self.path)
            if real == nas or real.startswith(nas + os.sep):
                shown = "Shared/" + os.path.relpath(real, nas)
            else:
                shown = ("~/" + os.path.relpath(self.path, root)) if root else self.path
        self.path_label.configure(text=shown)

    # ---- actions
    def new_doc(self):
        if self.is_dirty() and not self._ask_discard():
            return
        self.text.delete("1.0", "end")
        self.text.edit_reset()
        self.text.edit_modified(False)
        self.path = None
        self._refresh_title()

    def open_dialog(self):
        rel = self.app.ask_string("Open", "File to open (inside your home folder):")
        if rel:
            path = self.app.resolve_in_home(rel)
            if path:
                self.open_path(path)

    def open_path(self, path):
        if self.is_dirty() and not self._ask_discard():
            return
        try:
            if os.path.getsize(path) > MAX_EDIT_BYTES:
                self.app.alert("TextEdit", "That file is too large to edit here.")
                return
            with open(path, "r", encoding="utf-8") as f:
                content = f.read()
        except (OSError, UnicodeDecodeError) as e:
            self.app.alert("TextEdit", f"Cannot open that file: {getattr(e, 'strerror', None) or 'not a text file'}.")
            return
        self.text.delete("1.0", "end")
        self.text.insert("1.0", content)
        self.text.edit_reset()
        self.text.edit_modified(False)
        self.path = path
        self._refresh_title()

    def save(self):
        if self.reply is not None:
            self._finish("save", self.contents())
            return True
        if not self.path:
            return self.save_as()
        return self._write(self.path)

    def save_as(self):
        rel = self.app.ask_string("Save As", "File name (inside your home folder):",
                                  os.path.basename(self.path) if self.path else "untitled.txt")
        if not rel:
            return False
        path = self.app.resolve_in_home(rel)
        if not path:
            return False
        if os.path.isdir(path):
            self.app.alert("Save As", "That is a folder.")
            return False
        if os.path.exists(path) and path != self.path:
            if not self.app.confirm("Save As", f"'{os.path.basename(path)}' already exists. Replace it?",
                                    "Replace"):
                return False
        return self._write(path)

    def _write(self, path):
        if not self.app.term.file_access_ok(path):
            self.app.alert("Access Denied", "Files can only be saved inside your home folder or the Shared disk.")
            return False
        body = self.contents()
        old_size = os.path.getsize(path) if os.path.isfile(path) else 0
        problem = self.app.term.storage_problem(path, len(body.encode("utf-8")) - old_size)
        if problem:
            self.app.alert("TextEdit", "Could not save: " + problem)
            return False
        self.app.term.nas_keep_version(path)
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(body)
        except OSError as e:
            self.app.alert("TextEdit", f"Could not save: {e.strerror}")
            return False
        self.path = path
        self.text.edit_modified(False)
        self._refresh_title()
        return True

    def _ask_discard(self):
        name = os.path.basename(self.path) if self.path else "Untitled"
        choice = self.app.choose(
            "Unsaved changes", f"Save changes to '{name}'?",
            ("Cancel", "Don't Save", "Save"))
        if choice == "Save":
            return self.save()
        return choice == "Don't Save"

    def _finish(self, kind, text):
        if self.done:
            return
        self.done = True
        self.reply.put((kind, text))
        self.destroy_window()

    def close(self):
        if self.reply is not None:
            self._finish("cancel", None)
            return
        if self.is_dirty() and not self._ask_discard():
            return
        self.destroy_window()

    def menus(self):
        if self.reply is not None:
            return [("File", [("Save", self.save), ("Cancel", self.close)])]
        return [("File", [("New", self.new_doc), ("Open...", self.open_dialog), None,
                          ("Save", self.save), ("Save As...", self.save_as)])]


# ------------------------------------------------------------- web pages: HTML + CSS (pure Python, no Tk)
# The desktop Browser shows real sites with their own look: it reads the page's <style> blocks and linked
# stylesheets and applies a useful subset of CSS (colours, bold / italic / underline, sizes, alignment, hidden
# elements, lists, simple selectors, @media, var()). It runs no scripts and never loads images or fonts
# (url() is ignored). Everything here works on text and is bounded; the Tk drawing is in BrowserWindow.
WEB_VIEW_WIDTH = 900                     # the page width that @media rules are judged against
MAX_SHEETS = 8                           # linked stylesheets fetched per page
MAX_CSS_BYTES = 500_000                  # all CSS of one page together
MAX_RULES = 8000
MAX_EVENTS = 80_000                      # HTML tokens read per page
MAX_DEPTH = 200                          # nesting depth
MAX_OUT_CHARS = 300_000                  # characters shown per page
RENDER_BUDGET_SECONDS = 8.0              # after this the rest of the page is shown with default styles only
PAGE_FG, PAGE_BG, LINK_FG = "#202124", "#ffffff", "#1a0dab"

NAMED_COLORS = {
    "black": "#000000", "white": "#ffffff", "red": "#ff0000", "green": "#008000", "blue": "#0000ff",
    "yellow": "#ffff00", "orange": "#ffa500", "purple": "#800080", "gray": "#808080", "grey": "#808080",
    "silver": "#c0c0c0", "maroon": "#800000", "olive": "#808000", "lime": "#00ff00", "aqua": "#00ffff",
    "cyan": "#00ffff", "teal": "#008080", "navy": "#000080", "fuchsia": "#ff00ff", "magenta": "#ff00ff",
    "pink": "#ffc0cb", "brown": "#a52a2a", "gold": "#ffd700", "crimson": "#dc143c", "coral": "#ff7f50",
    "indigo": "#4b0082", "violet": "#ee82ee", "tomato": "#ff6347", "salmon": "#fa8072", "khaki": "#f0e68c",
    "lightgray": "#d3d3d3", "lightgrey": "#d3d3d3", "darkgray": "#a9a9a9", "darkgrey": "#a9a9a9",
    "lightblue": "#add8e6", "darkblue": "#00008b", "darkred": "#8b0000", "darkgreen": "#006400",
    "whitesmoke": "#f5f5f5", "ivory": "#fffff0", "beige": "#f5f5dc", "lightgreen": "#90ee90",
    "skyblue": "#87ceeb", "royalblue": "#4169e1", "steelblue": "#4682b4", "dimgray": "#696969",
    "dimgrey": "#696969", "firebrick": "#b22222", "forestgreen": "#228b22", "orangered": "#ff4500",
    "chocolate": "#d2691e", "tan": "#d2b48c", "plum": "#dda0dd", "turquoise": "#40e0d0",
    "slategray": "#708090", "slategrey": "#708090", "midnightblue": "#191970", "darkorange": "#ff8c00",
    "lightyellow": "#ffffe0", "lavender": "#e6e6fa", "gainsboro": "#dcdcdc", "snow": "#fffafa",
    "aliceblue": "#f0f8ff", "dodgerblue": "#1e90ff", "seagreen": "#2e8b57", "hotpink": "#ff69b4",
}


def parse_color(value):
    """'#rrggbb' for a CSS colour value, or None (transparent, unknown, currentcolor, nearly invisible)."""
    v = str(value).strip().lower()
    m = re.fullmatch(r"#([0-9a-f]{3,8})", v)
    if m:
        h = m.group(1)
        if len(h) in (3, 4):
            h = "".join(c * 2 for c in h)
        if len(h) == 8 and int(h[6:], 16) < 26:
            return None
        return ("#" + h[:6]) if len(h) in (6, 8) else None
    m = re.fullmatch(r"(rgba?|hsla?)\(([^)]*)\)", v)
    if m:
        parts = [p for p in re.split(r"[\s,/]+", m.group(2).strip()) if p]
        if len(parts) < 3:
            return None
        try:
            if len(parts) >= 4:
                a = parts[3]
                alpha = float(a[:-1]) / 100 if a.endswith("%") else float(a)
                if alpha < 0.1:
                    return None
            if m.group(1).startswith("rgb"):
                rgb = [round(float(p[:-1]) * 2.55) if p.endswith("%") else round(float(p)) for p in parts[:3]]
            else:
                import colorsys
                hue = float(parts[0].replace("deg", "")) % 360 / 360.0
                sat, lig = float(parts[1].rstrip("%")) / 100, float(parts[2].rstrip("%")) / 100
                r, g, b = colorsys.hls_to_rgb(hue, max(0, min(1, lig)), max(0, min(1, sat)))
                rgb = [round(r * 255), round(g * 255), round(b * 255)]
        except ValueError:
            return None
        return "#%02x%02x%02x" % tuple(max(0, min(255, x)) for x in rgb)
    return NAMED_COLORS.get(v)


def _first_color(value):
    """The first colour inside a value such as a `background` shorthand (url(...) is never looked at)."""
    value = re.sub(r"url\([^)]*\)", " ", value.lower())
    for token in re.findall(r"(?:rgba?|hsla?)\([^)]*\)|#[0-9a-f]{3,8}\b|[a-z]+", value):
        color = parse_color(token)
        if color:
            return color
    return None


def _luminance(color):
    channels = []
    for i in (1, 3, 5):
        c = int(color[i:i + 2], 16) / 255.0
        channels.append(c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4)
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def readable(fg, bg):
    """fg, unless it would be (nearly) invisible on bg. We cannot draw background images, so a site's white text
    on an image would otherwise vanish on our plain background."""
    l1, l2 = _luminance(fg), _luminance(bg)
    ratio = (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)
    if ratio >= 2.0:
        return fg
    return "#000000" if l2 > 0.4 else "#ffffff"


def _split_top(text, seps):
    """Split at the characters in `seps`, but not inside ( ), [ ] or quotes."""
    out, cur, depth, quote = [], [], 0, None
    for ch in text:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
        elif ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        elif depth == 0 and ch in seps:
            out.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    out.append("".join(cur))
    return out


CSS_CARE = {"color", "background-color", "background", "font-weight", "font-style", "font-size", "font-family",
            "text-decoration", "text-decoration-line", "text-align", "display", "visibility", "white-space",
            "text-transform"}


def parse_decls(text):
    """'a: b; c: d !important' -> [(prop, value, important)] for the properties we use (and --custom ones)."""
    out = []
    for part in _split_top(text, ";")[:200]:
        if ":" not in part:
            continue
        name, value = part.split(":", 1)
        name, value = name.strip().lower(), value.strip()
        important = bool(re.search(r"!\s*important\s*$", value, re.I))
        if important:
            value = re.sub(r"!\s*important\s*$", "", value, flags=re.I).strip()
        if name in CSS_CARE:
            out.append((name, value.lower(), important))
        elif name.startswith("--"):
            out.append((name, value, important))
    return out


def media_ok(cond):
    """Does an @media / media="" condition apply to a screen about WEB_VIEW_WIDTH px wide (light colours)?"""
    cond = cond.strip().lower()
    if not cond:
        return True
    for query in cond.split(","):
        query = query.strip()
        if not query or query.startswith("not "):
            continue
        ok = True
        if re.search(r"\b(print|speech|tv|braille)\b", query):
            ok = False
        for feature, value in re.findall(r"\(\s*([a-z-]+)\s*(?::\s*([^)]*))?\)", query):
            number = re.match(r"\s*([\d.]+)\s*(px|em|rem)?", value or "")
            size = float(number.group(1)) * (16 if number.group(2) in ("em", "rem") else 1) if number else None
            if feature == "min-width" and size is not None and size > WEB_VIEW_WIDTH:
                ok = False
            elif feature == "max-width" and size is not None and size < WEB_VIEW_WIDTH:
                ok = False
            elif feature == "prefers-color-scheme" and (value or "").strip() == "dark":
                ok = False
            elif feature in ("hover",) and (value or "").strip() == "none":
                ok = False
        if ok:
            return True
    return False


_COMPOUND = re.compile(r"(\*|[a-zA-Z][\w-]*)?((?:[.#][\w-]+)*)$")


def parse_selector(sel):
    """One selector -> (chain, specificity), or None if it uses something we do not support (attribute and
    pseudo selectors, sibling combinators). chain: [(combinator, tag, ids, classes), ...] left to right."""
    sel = sel.strip().replace(":root", "html")
    if not sel or any(c in sel for c in "[:\\+~|"):
        return None
    chain, comb = [], " "
    for token in re.findall(r"[^\s>]+|>", sel):
        if token == ">":
            comb = ">"
            continue
        m = _COMPOUND.match(token)
        if not m:
            return None
        tag = (m.group(1) or "").lower()
        ids, classes = [], []
        for part in re.findall(r"[.#][\w-]+", m.group(2) or ""):
            (ids if part[0] == "#" else classes).append(part[1:])
        chain.append((comb, "" if tag == "*" else tag, tuple(ids), frozenset(classes)))
        comb = " "
    if not chain:
        return None
    spec = (sum(len(c[2]) for c in chain), sum(len(c[3]) for c in chain), sum(1 for c in chain if c[1]))
    return chain, spec


class Stylesheet:
    """Rules indexed by the key of their rightmost compound selector (id, class, tag or none)."""

    def __init__(self):
        self.by_id, self.by_class, self.by_tag, self.universal = {}, {}, {}, []
        self.count = 0

    def add(self, chain, spec, order, decls):
        # what the ANCESTOR parts of the selector need to exist at all (a quick test before the real match)
        need = tuple([("t", c[1]) for c in chain[:-1] if c[1]] + [("i", i) for c in chain[:-1] for i in c[2]]
                     + [("c", k) for c in chain[:-1] for k in c[3]])
        rule = (spec, order, chain, decls, need)
        _, tag, ids, classes = chain[-1]
        if ids:
            self.by_id.setdefault(ids[-1], []).append(rule)
        elif classes:
            self.by_class.setdefault(sorted(classes)[0], []).append(rule)
        elif tag:
            self.by_tag.setdefault(tag, []).append(rule)
        else:
            self.universal.append(rule)
        self.count += 1

    def candidates(self, el):
        out = list(self.universal)
        out += self.by_tag.get(el["tag"], ())
        if el["id"]:
            out += self.by_id.get(el["id"], ())
        for c in el["classes"]:
            out += self.by_class.get(c, ())
        return out

    def parse(self, css, order=0, depth=0):
        """Add the rules of a stylesheet text. Returns the next rule order number."""
        css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
        i, n = 0, len(css)
        while i < n and self.count < MAX_RULES:
            j = css.find("{", i)
            if j < 0:
                break
            k = css.find(";", i, j)                                     # (bounded: no scan of the whole rest)
            prelude = css[i:j].strip()
            if prelude.startswith("@") and k >= 0:                      # @import / @charset: no block
                i = k + 1
                continue
            end, level, quote = j, 0, None                              # the matching close brace
            while end < n:
                ch = css[end]
                if quote:
                    if ch == quote:
                        quote = None
                elif ch in "\"'":
                    quote = ch
                elif ch == "{":
                    level += 1
                elif ch == "}":
                    level -= 1
                    if level == 0:
                        break
                end += 1
            block = css[j + 1:end]
            i = end + 1
            if prelude.startswith("@"):
                name = prelude.split(None, 1)[0].lower()
                if depth < 3 and ((name == "@media" and media_ok(prelude[6:]))
                                  or (name == "@supports" and " not " not in " " + prelude.lower() + " ")
                                  or name == "@layer"):
                    order = self.parse(block, order, depth + 1)
                continue                                                # @font-face, @keyframes, ...: not used
            decls = parse_decls(block)
            if not decls:
                continue
            for sel in _split_top(prelude, ","):
                parsed = parse_selector(sel)
                if parsed:
                    order += 1
                    self.add(parsed[0], parsed[1], order, decls)
        return order


def _compound_match(comp, el):
    _, tag, ids, classes = comp
    if tag and el["tag"] != tag:
        return False
    if ids and any(i != el["id"] for i in ids):
        return False
    return not classes or classes <= el["classes"]


def _chain_match(chain, k, stack, pos):
    if not _compound_match(chain[k], stack[pos]):
        return False
    if k == 0:
        return True
    if chain[k][0] == ">":
        return pos > 0 and _chain_match(chain, k - 1, stack, pos - 1)
    return any(_chain_match(chain, k - 1, stack, p) for p in range(pos - 1, -1, -1))


# ---- HTML: tokenised once into a flat event list (so the stylesheets can be fetched before styling)
class _HtmlEvents(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.events, self.sheets, self.title = [], [], ""
        self._style, self._title = None, None

    def handle_starttag(self, tag, attrs):
        if len(self.events) >= MAX_EVENTS:
            return
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "link" and "stylesheet" in a.get("rel", "").lower().split() and a.get("href"):
            if media_ok(a.get("media", "")) and len(self.sheets) < 40:
                self.sheets.append(["link", a["href"]])
        elif tag == "style":
            self._style = []
            return
        elif tag == "title":
            self._title = []
        self.events.append(("s", tag, a))

    def handle_endtag(self, tag):
        if tag == "style" and self._style is not None:
            self.sheets.append(["style", "".join(self._style)[:MAX_CSS_BYTES]])
            self._style = None
            return
        if tag == "title" and self._title is not None:
            self.title = re.sub(r"\s+", " ", "".join(self._title)).strip()[:200]
            self._title = None
        if len(self.events) < MAX_EVENTS:
            self.events.append(("e", tag, None))

    def handle_data(self, data):
        if self._style is not None:
            self._style.append(data)
            return
        if self._title is not None:
            self._title.append(data)
        if len(self.events) < MAX_EVENTS:
            self.events.append(("t", data, None))


VOID_TAGS = {"br", "hr", "img", "input", "meta", "link", "area", "base", "col", "embed", "source", "track", "wbr",
             "param"}
HIDDEN_TAGS = {"head", "script", "style", "noscript", "template", "svg", "canvas", "video", "audio", "iframe",
               "object", "select", "datalist", "map", "dialog"}
BLOCK_TAGS = set("address article aside blockquote body caption center dd details div dl dt fieldset figcaption "
                 "figure footer form h1 h2 h3 h4 h5 h6 header hgroup html li main nav ol p pre section summary "
                 "table tbody thead tfoot tr ul".split())
PARA_TAGS = {"p", "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "blockquote", "table", "pre", "dl", "figure"}
AUTOCLOSE = {"p", "li", "option", "dt", "dd", "tr", "td", "th"}
UA_STYLE = {
    "h1": dict(size=32, bold=True), "h2": dict(size=24, bold=True), "h3": dict(size=18.7, bold=True),
    "h4": dict(size=16, bold=True), "h5": dict(size=13.3, bold=True), "h6": dict(size=10.7, bold=True),
    "b": dict(bold=True), "strong": dict(bold=True), "th": dict(bold=True),
    "i": dict(italic=True), "em": dict(italic=True), "cite": dict(italic=True), "dfn": dict(italic=True),
    "u": dict(under=True), "ins": dict(under=True),
    "s": dict(strike=True), "strike": dict(strike=True), "del": dict(strike=True),
    "code": dict(family="mono"), "kbd": dict(family="mono"), "samp": dict(family="mono"),
    "tt": dict(family="mono"), "pre": dict(family="mono", pre=True),
    "small": dict(size_mul=0.83), "sub": dict(size_mul=0.83), "sup": dict(size_mul=0.83),
    "big": dict(size_mul=1.2), "center": dict(align="center"), "mark": dict(bg="#fff3a0", color="#000000"),
}
SIZE_WORDS = {"xx-small": 9, "x-small": 10, "small": 13, "medium": 16, "large": 18, "x-large": 24,
              "xx-large": 32, "xxx-large": 48}
FAMILY_KINDS = (("monospace", "mono"), ("courier", "mono"), ("consolas", "mono"), ("menlo", "mono"),
                ("monaco", "mono"), ("mono", "mono"), ("serif", "serif"), ("georgia", "serif"),
                ("times", "serif"), ("garamond", "serif"), ("palatino", "serif"), ("cambria", "serif"),
                ("sans-serif", "sans"), ("arial", "sans"), ("helvetica", "sans"), ("verdana", "sans"),
                ("tahoma", "sans"), ("segoe", "sans"), ("system-ui", "sans"), ("roboto", "sans"),
                ("inter", "sans"))
POINT_STEPS = (8, 9, 10, 11, 12, 13, 14, 16, 18, 20, 22, 24, 28, 32, 36, 42, 48)
ROOT_STYLE = dict(color=None, bg=None, bold=False, italic=False, under=False, strike=False, size=16.0,
                  family="sans", align=None, pre=False, transform=None, hidden=False, vars={})


def _px(value, base):
    """A CSS length in px (relative units use `base`), or None."""
    value = value.strip()
    if value in SIZE_WORDS:
        return float(SIZE_WORDS[value])
    if value == "smaller":
        return base * 0.83
    if value == "larger":
        return base * 1.2
    m = re.fullmatch(r"([\d.]+)\s*(px|em|rem|%|pt|ex|ch|vw|vh)?", value)
    if not m:
        return None
    try:
        number = float(m.group(1))
    except ValueError:
        return None
    unit = m.group(2) or "px"
    return {"px": number, "em": number * base, "ex": number * base * 0.5, "ch": number * base * 0.5,
            "rem": number * 16, "%": number * base / 100.0, "pt": number * 4 / 3,
            "vw": number * 9, "vh": number * 6}[unit]


def _resolve_vars(value, variables):
    for _ in range(4):
        if "var(" not in value:
            break
        value = re.sub(r"var\(\s*(--[\w-]+)\s*(?:,\s*([^()]*))?\)",
                       lambda m: variables.get(m.group(1), m.group(2) if m.group(2) is not None else "\x00"), value)
    return None if ("var(" in value or "\x00" in value) else value


def _apply_decl(st, prop, value):
    if "var(" in value:
        value = _resolve_vars(value, st["vars"])
        if value is None:
            return
        value = value.lower()
    if value in ("inherit", "initial", "unset", "revert"):
        return
    if prop == "color":
        color = parse_color(value)
        if color:
            st["color"] = color
    elif prop in ("background-color", "background"):
        color = _first_color(value)
        if color:
            st["bg"] = color
        elif prop == "background-color" or re.search(r"\b(none|transparent)\b", value):
            st["bg"] = None
    elif prop == "font-weight":
        if value in ("bold", "bolder") or (value.isdigit() and int(value) >= 600):
            st["bold"] = True
        elif value in ("normal", "lighter") or value.isdigit():
            st["bold"] = False
    elif prop == "font-style":
        st["italic"] = value in ("italic", "oblique") or value.startswith("oblique")
    elif prop in ("text-decoration", "text-decoration-line"):
        if "underline" in value or "line-through" in value:
            st["under"], st["strike"] = "underline" in value, "line-through" in value
        elif "none" in value:
            st["under"] = st["strike"] = False
    elif prop == "font-size":
        px = _px(value, st["size"])
        if px is not None:
            st["size"] = max(8.0, min(64.0, px))
    elif prop == "font-family":
        names = [n.strip(" \"'") for n in value.split(",")]
        for name in names:
            kind = next((k for key, k in FAMILY_KINDS if key in name), None)
            if kind:
                st["family"] = kind
                break
    elif prop == "text-align":
        st["align"] = value if value in ("center", "right") else ("left" if value in ("left", "start", "justify") else None)
    elif prop == "white-space":
        st["pre"] = value in ("pre", "pre-wrap", "pre-line", "break-spaces")
    elif prop == "text-transform":
        st["transform"] = value if value in ("uppercase", "lowercase", "capitalize") else None
    elif prop == "display":
        if value == "none":
            st["hidden"] = True
        elif value in ("block", "flex", "grid", "list-item", "table", "table-row", "flow-root", "table-caption"):
            st["disp"] = "block"
        elif value in ("inline", "inline-block", "inline-flex", "inline-grid", "contents", "table-cell"):
            st["disp"] = "inline"
    elif prop == "visibility":
        if value in ("hidden", "collapse"):
            st["hidden"] = True


class WebPage:
    """A styled page: runs = [(text, style_key | None, link_id | None)], links = {id: target or None}."""

    def __init__(self):
        self.title, self.runs, self.links = "", [], {}
        self.bg, self.fg = PAGE_BG, PAGE_FG
        self.status, self.final_url = 200, ""
        self.sheets_used, self.truncated = 0, False


class _Out:
    def __init__(self, page):
        self.page, self.total, self.nl = page, 0, 2        # 2: counts as "just after a blank line"
        self.space = True                                  # last character was a space / newline

    def _add(self, text, key, link):
        runs = self.page.runs
        if runs and runs[-1][1] == key and runs[-1][2] == link:
            runs[-1] = (runs[-1][0] + text, key, link)
        else:
            runs.append((text, key, link))
        self.total += len(text)

    def text(self, s, key, link, pre=False):
        if self.total >= MAX_OUT_CHARS:
            self.page.truncated = True
            return
        room = MAX_OUT_CHARS - self.total
        if len(s) > room:
            s, self.page.truncated = s[:room], True
        if pre:
            s = s.replace("\r", "")
        else:
            s = re.sub(r"\s+", " ", s)
            if self.space:
                s = s.lstrip(" ")
        if not s:
            return
        self._add(s, key, link)
        self.space = s[-1] in " \n"
        self.nl = len(s) - len(s.rstrip("\n")) if s.endswith("\n") else 0

    def raw(self, s, key, link=None):
        self._add(s, key, link)
        self.space = s[-1:] in (" ", "\n")
        self.nl = 0

    def br(self):
        if self.page.runs and self.nl < 2:
            self._add("\n", None, None)
            self.nl += 1
            self.space = True

    def newline(self, blank=False):
        need = (2 if blank else 1) - self.nl
        if need > 0 and self.page.runs:
            self._add("\n" * need, None, None)
            self.nl += need
            self.space = True


def render_page(events, sheet_texts, base_url, title=""):
    """Style the HTML events with the stylesheets (list of CSS texts, in document order) -> WebPage."""
    page = WebPage()
    page.title = title
    sheet = Stylesheet()
    order, budget = 0, MAX_CSS_BYTES
    for css in sheet_texts:
        if css and budget > 0:
            order = sheet.parse(css[:budget], order)
            budget -= len(css)
    page.sheets_used = sum(1 for css in sheet_texts if css)
    out = _Out(page)
    stack, link_count = [], 0
    page_bg = None
    seen = collections.Counter()                    # tags / ids / classes of the open elements
    deadline = time.monotonic() + RENDER_BUDGET_SECONDS

    def pop():
        el = stack.pop()
        seen.subtract(el["keys"])
        return el
    needs_root = not any(ev[0] == "s" and ev[1] == "html" for ev in events[:60])

    def key_of(st):
        fg = st["color"] or PAGE_FG
        bg = st["bg"] if st["bg"] and st["bg"] != page_bg else None
        fg = readable(fg, bg or page_bg or PAGE_BG)
        points = min(POINT_STEPS, key=lambda p: abs(p - st["size"] * 0.875))
        return (fg, bg, st["bold"], st["italic"], st["under"], st["strike"], points, st["family"], st["align"])

    def begin(tag, a):
        nonlocal page_bg, link_count
        parent = stack[-1]["st"] if stack else ROOT_STYLE
        st = dict(parent)
        st["disp"], st["own_vars"] = None, False
        ua = UA_STYLE.get(tag, {})
        for prop, value in ua.items():
            if prop == "size_mul":
                st["size"] = st["size"] * value
            else:
                st[prop] = value
        if tag in HIDDEN_TAGS or "hidden" in a:
            st["hidden"] = True
        is_link = tag == "a" and bool(a.get("href"))
        if is_link:
            st["color"], st["under"] = LINK_FG, True
        if tag == "font" and a.get("color"):
            st["color"] = parse_color(a["color"]) or st["color"]
        if a.get("align", "").lower() in ("center", "right", "left"):
            st["align"] = a["align"].lower()
        el = {"tag": tag, "id": a.get("id", "").strip(), "classes": frozenset(a.get("class", "").split()[:30]),
              "st": st, "n": 0, "cells": 0, "link": None}
        el["keys"] = [("t", tag)] + ([("i", el["id"])] if el["id"] else []) + [("c", k) for k in el["classes"]]
        stack.append(el)
        seen.update(el["keys"])
        entries = []
        late = time.monotonic() > deadline
        if late:
            page.truncated = True                       # too slow (a huge stylesheet): default styles from here on
        for spec, o, chain, decls, need in (() if late else sheet.candidates(el)):
            if all(seen[k] > 0 for k in need) and _chain_match(chain, len(chain) - 1, stack, len(stack) - 1):
                for prop, value, important in decls:
                    entries.append((important, spec, o, prop, value))
        if a.get("style"):
            for prop, value, important in parse_decls(a["style"]):
                entries.append((important, (1000, 0, 0), 0, prop, value))
        entries.sort(key=lambda e: e[:3])
        for _, _, _, prop, value in entries:           # custom properties first: other values may use them
            if prop.startswith("--"):
                if not st["own_vars"]:
                    st["vars"], st["own_vars"] = dict(st["vars"]), True
                st["vars"][prop] = value
        for _, _, _, prop, value in entries:
            if not prop.startswith("--"):
                _apply_decl(st, prop, value)
        if tag in ("html", "body") and st["bg"]:
            page_bg = st["bg"]
        if is_link and not st["hidden"]:
            link_count += 1
            el["link"] = link_count
            try:
                target = urljoin(base_url, a["href"].strip())
            except ValueError:
                target = None
            page.links[link_count] = target if len(page.links) < 1500 else None
        elif parent is not ROOT_STYLE and stack[:-1]:
            el["link"] = stack[-2]["link"]
        disp = st["disp"] or ("block" if tag in BLOCK_TAGS else "inline")
        el["block"] = disp == "block"
        if st["hidden"]:
            return
        if el["block"]:
            out.newline(blank=tag in PARA_TAGS)
        if tag == "li":
            owner = next((e for e in reversed(stack[:-1]) if e["tag"] in ("ul", "ol")), None)
            indent = "    " * max(0, sum(1 for e in stack[:-1] if e["tag"] in ("ul", "ol")) - 1)
            if owner is not None and owner["tag"] == "ol":
                owner["n"] += 1
                marker = "%s%d. " % (indent, owner["n"])
            else:
                marker = indent + "• "
            out.raw(marker, key_of(st))
        elif tag == "tr":
            out.newline()
        elif tag in ("td", "th"):
            row = next((e for e in reversed(stack[:-1]) if e["tag"] == "tr"), None)
            if row is not None:
                if row["cells"]:
                    out.raw("   ", None)
                row["cells"] += 1

    def finish(el):
        if not el["st"]["hidden"] and el["block"]:
            out.newline(blank=el["tag"] in PARA_TAGS)

    def void(tag, a):
        parent = stack[-1] if stack else None
        st = parent["st"] if parent else ROOT_STYLE
        if st["hidden"]:
            return
        link = parent["link"] if parent else None
        if tag == "br":
            out.br()
        elif tag == "hr":
            out.newline()
            out.raw("─" * 40, ("#888888", None, False, False, False, False, 12, "sans", None))
            out.newline()
        elif tag == "img":
            alt = re.sub(r"\s+", " ", a.get("alt", "")).strip()[:80]
            if alt:
                out.text("[" + alt + "]", (readable("#666666", page_bg or PAGE_BG), None, False, True, False,
                                           12, "sans", st["align"]), link)
        elif tag == "input" and a.get("type", "").lower() in ("submit", "button", "reset"):
            label = re.sub(r"\s+", " ", a.get("value", "") or a.get("type", "")).strip()[:40]
            if label:
                out.text("[" + label + "]", key_of(st), link)

    if needs_root:                         # fragments without <html>: :root / html rules and variables still apply
        begin("html", {})
    for kind, x, a in events:
        if len(stack) >= MAX_DEPTH or out.total >= MAX_OUT_CHARS:
            page.truncated = True
            break
        if kind == "s":
            tag = x
            if tag in VOID_TAGS:
                void(tag, a)
                continue
            if stack and tag in AUTOCLOSE and stack[-1]["tag"] == tag:
                finish(pop())
            elif stack and tag in BLOCK_TAGS and stack[-1]["tag"] == "p":
                finish(pop())
            begin(tag, a)
        elif kind == "e":
            tag = x
            if tag in VOID_TAGS:
                continue
            for pos in range(len(stack) - 1, -1, -1):
                if stack[pos]["tag"] == tag:
                    while len(stack) > pos:
                        finish(pop())
                    break
        else:
            st = stack[-1]["st"] if stack else ROOT_STYLE
            if st["hidden"]:
                continue
            data = x
            if st["transform"] == "uppercase":
                data = data.upper()
            elif st["transform"] == "lowercase":
                data = data.lower()
            elif st["transform"] == "capitalize":
                data = data.title()
            link = stack[-1]["link"] if stack else None
            out.text(data, key_of(st), link, pre=st["pre"])
    page.bg = page_bg or PAGE_BG
    page.fg = readable(PAGE_FG, page.bg)
    while page.runs and page.runs[-1][1] is None and page.runs[-1][0].strip() == "":
        page.runs.pop()
    return page


def page_from_html(html, base_url, fetch_css=None):
    """HTML text -> WebPage. fetch_css(list_of_absolute_urls) -> {url: css_text} loads linked stylesheets
    (None: no stylesheet is loaded, only <style> blocks and style="" are used)."""
    parser = _HtmlEvents()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        pass
    urls = []
    for entry in parser.sheets:
        if entry[0] == "link":
            try:
                url = urljoin(base_url, entry[1].strip())
            except ValueError:
                url = ""
            entry[1] = url
            if url and url not in urls and len(urls) < MAX_SHEETS:
                urls.append(url)
    fetched = fetch_css(urls) if (fetch_css and urls) else {}
    texts = [e[1] if e[0] == "style" else fetched.get(e[1], "") for e in parser.sheets]
    return render_page(parser.events, texts, base_url, parser.title)


def fetch_web_page(term, address):
    """Helper-thread job of the Browser: download the page and its stylesheets, return (WebPage, None) or
    (None, error). Stylesheets obey the same rules as pages (http / https only) and a public page cannot make
    the browser fetch them from this machine or a private network. Images, fonts and scripts are never loaded."""
    raw, error = term._fetch_web_resource(address)
    if error:
        return None, error
    body, content_type, status, final_url = raw
    if "html" in content_type.lower() or body.lstrip()[:200].lower().startswith(("<!doctype", "<html", "<")):
        page_host = (urlsplit(final_url).hostname or "")

        def fetch_css(urls):
            keep = [u for u in urls if term._web_url(u) and (term._is_private_host(page_host)
                                                             or not term._is_private_host(urlsplit(u).hostname))]
            result = {}
            if not keep:
                return result
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                futures = {pool.submit(term._fetch_web_resource, u, "css"): u for u in keep}
                try:
                    for fut in concurrent.futures.as_completed(futures, timeout=15):
                        got, err = fut.result()
                        if got and not err and "html" not in got[1].lower():
                            result[futures[fut]] = got[0]
                except Exception:
                    pass
            return result

        page = page_from_html(body, final_url, fetch_css)
        if not page.title:
            page.title = final_url
    else:
        page = WebPage()
        page.title = final_url
        page.runs = [(body.strip()[:MAX_OUT_CHARS], (PAGE_FG, None, False, False, False, False, 12, "mono", None), None)]
    page.status, page.final_url = status, final_url
    return page, None



# ------------------------------------------------------------- a REAL browser engine, shown in Tk
CHROME_CANDIDATES = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    "/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta",
)
# Sound: the page plays its audio inside the engine's own process, straight to the speakers (we only mirror the picture).
# The Browser's speaker button mutes by switching every <video> / <audio> of the page (and of frames opened later) off and
# on again; it only un-mutes what IT muted, so a player's own mute button keeps working. Installed in every new document.
MUTE_HOOK = """(function (flag) {
  window.__tosMute = flag;
  if (window.__tosMuteTimer) { return; }
  var mine = new WeakSet();
  function sweep() {
    var list = document.querySelectorAll('video,audio');
    for (var i = 0; i < list.length; i++) {
      var m = list[i];
      if (window.__tosMute) { if (!m.muted) { m.muted = true; mine.add(m); } }
      else if (mine.has(m)) { m.muted = false; mine.delete(m); }
    }
  }
  window.__tosMuteTimer = setInterval(sweep, 300);
  sweep();
})(%s);"""


def mute_source(muted):
    return MUTE_HOOK % ("true" if muted else "false")


CHROME_NAMES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge")
CHROME_FLAGS = ("--headless=new", "--remote-debugging-pipe", "--no-first-run", "--no-default-browser-check",
                "--use-mock-keychain", "--password-store=basic", "--disable-extensions", "--disable-sync",
                "--disable-component-update", "--disable-background-networking",
                "--disable-features=Translate,MediaRouter", "--force-device-scale-factor=1")


def find_chrome():
    """The path of an installed Chrome / Chromium / Edge / Brave, or None."""
    for path in CHROME_CANDIDATES:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    for name in CHROME_NAMES:
        found = shutil.which(name)
        if found:
            return found
    return None


class ChromeSession:
    """A real Chrome (or Chromium / Edge) running headless in ITS OWN PROCESS, driven over the DevTools pipe
    (--remote-debugging-pipe: no network port at all). The page's HTML, CSS and JavaScript run inside Chrome,
    never inside Python or Tk; we only receive its picture (screencast frames) and send back the person's
    mouse and keyboard. Pure standard library. All callbacks arrive on the reader thread."""

    def __init__(self, binary, profile_dir, on_event, log_path=None):
        self.binary, self.profile_dir, self.on_event, self.log_path = binary, profile_dir, on_event, log_path
        self.proc, self.w_cmd, self.r_resp = None, None, None
        self._next, self._pending, self._lock = 0, {}, threading.Lock()
        self.session_id, self.target_id = None, None
        self.alive = False

    def start(self):
        os.makedirs(self.profile_dir, mode=0o700, exist_ok=True)
        import fcntl
        r_cmd, w_cmd = os.pipe()
        r_resp, w_resp = os.pipe()
        high = [fcntl.fcntl(fd, fcntl.F_DUPFD, 20) for fd in (r_cmd, w_resp)]      # keep clear of fds 3 and 4
        for fd in (r_cmd, w_resp):
            os.close(fd)
        # Chrome reads commands on fd 3 and answers on fd 4: the shell puts our two pipe ends there
        argv = ["/bin/sh", "-c", 'exec "$0" "$@" 3<&%d 4>&%d' % (high[0], high[1]), self.binary,
                *CHROME_FLAGS, "--user-data-dir=" + self.profile_dir, "about:blank"]
        log = open(self.log_path, "wb") if self.log_path else subprocess.DEVNULL      # what Chrome says goes here
        try:
            self.proc = subprocess.Popen(argv, pass_fds=tuple(high), stdin=subprocess.DEVNULL,
                                         stdout=log, stderr=log, start_new_session=True)
        finally:
            for fd in high:
                os.close(fd)
            if self.log_path:
                log.close()
        _note_pid(self.profile_dir, self.proc.pid)
        self.w_cmd, self.r_resp = w_cmd, r_resp
        self.alive = True
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self):
        buf = b""
        try:
            while True:
                chunk = os.read(self.r_resp, 1 << 20)
                if not chunk:
                    break
                buf += chunk
                while b"\0" in buf:
                    raw, buf = buf.split(b"\0", 1)
                    try:
                        msg = json.loads(raw)
                    except ValueError:
                        continue
                    self._dispatch(msg)
        except OSError:
            pass
        self.alive = False
        with self._lock:
            waiting, self._pending = list(self._pending.values()), {}
        for cb in waiting:
            try:
                cb(None, "browser engine closed")
            except Exception:
                pass
        try:
            self.on_event("engine.closed", {}, None)
        except Exception:
            pass

    def _dispatch(self, msg):
        if "id" in msg:
            with self._lock:
                cb = self._pending.pop(msg["id"], None)
            if cb:
                try:
                    cb(msg.get("result"), msg.get("error"))
                except Exception:
                    pass
        elif "method" in msg:
            try:
                self.on_event(msg["method"], msg.get("params") or {}, msg.get("sessionId"))
            except Exception:
                pass

    def send(self, method, params=None, callback=None, page=True):
        """Send one DevTools command (page=True: to the attached page, else to the browser itself)."""
        if not self.alive or self.w_cmd is None:
            if callback:
                callback(None, "browser engine closed")
            return
        with self._lock:
            self._next += 1
            mid = self._next
            if callback:
                self._pending[mid] = callback
        msg = {"id": mid, "method": method, "params": params or {}}
        if page and self.session_id:
            msg["sessionId"] = self.session_id
        try:
            os.write(self.w_cmd, json.dumps(msg).encode() + b"\0")
        except OSError:
            self.alive = False

    def call(self, method, params=None, timeout=15, page=True):
        """Blocking send (for helper threads and tests, never the GUI thread). Returns the result dict."""
        done, box = threading.Event(), []
        self.send(method, params, lambda result, error: (box.append((result, error)), done.set()), page)
        if not done.wait(timeout) or not box:
            raise TimeoutError(method)
        result, error = box[0]
        if error:
            raise RuntimeError("%s: %s" % (method, error if isinstance(error, str) else error.get("message", error)))
        return result or {}

    def open_page(self, width, height):
        """Create the one page, attach to it and turn on events. Blocking."""
        target = self.call("Target.createTarget", {"url": "about:blank"}, page=False)      # the size is set just below
        self.target_id = target["targetId"]
        att = self.call("Target.attachToTarget", {"targetId": self.target_id, "flatten": True}, page=False)
        self.session_id = att["sessionId"]
        self.call("Page.enable")
        self.call("Runtime.enable")
        self.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 1,
                                                         "mobile": False})
        try:
            self.call("Browser.setDownloadBehavior", {"behavior": "deny"}, page=False)
            self.call("Target.setDiscoverTargets", {"discover": True}, page=False)
        except (RuntimeError, TimeoutError):
            pass

    def close(self):
        self.alive = False
        proc, self.proc = self.proc, None
        for fd in (self.w_cmd, self.r_resp):
            try:
                if fd is not None:
                    os.close(fd)
            except OSError:
                pass
        self.w_cmd = self.r_resp = None
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass


# ------------------------------------------------------------- engines for the Browser window (Chrome, Firefox)
FIREFOX_CANDIDATES = (
    "/Applications/Firefox.app/Contents/MacOS/firefox",
    "/Applications/Firefox Developer Edition.app/Contents/MacOS/firefox",
    "/Applications/Firefox Nightly.app/Contents/MacOS/firefox",
)


def find_firefox():
    """The path of an installed Firefox, or None."""
    for path in FIREFOX_CANDIDATES:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return shutil.which("firefox")


def kill_stale_engine(profile_dir):
    """An engine left over from a crashed / killed earlier run still holds its profile and would make the next start
    fail. Only a process that is still alive AND whose command line names exactly this profile is stopped."""
    pid_file = os.path.join(profile_dir, ".terminalos.pid")
    try:
        with open(pid_file) as f:
            pid = int(f.read().strip())
        out = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True, timeout=5).stdout
        if pid > 1 and profile_dir in out:
            os.kill(pid, 15)
            for _ in range(30):
                time.sleep(0.1)
                try:
                    os.kill(pid, 0)
                except OSError:
                    break
    except (OSError, ValueError, subprocess.SubprocessError):
        pass


def _note_pid(profile_dir, pid):
    try:
        with open(os.path.join(profile_dir, ".terminalos.pid"), "w") as f:
            f.write(str(pid))
    except OSError:
        pass


def engine_log_tail(log_path, n=400):
    try:
        with open(log_path, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - n))
            return re.sub(r"\s+", " ", f.read().decode("utf-8", "replace")).strip()
    except OSError:
        return ""


class MiniWebSocket:
    """A tiny RFC 6455 WebSocket client (standard library only), enough to talk WebDriver BiDi to a Firefox on
    127.0.0.1. Text messages only; client frames are masked as the standard requires."""
    GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    MAX_MESSAGE = 64 * 1024 * 1024

    def __init__(self, port, path, timeout=5):
        import base64, hashlib, socket, struct
        self._struct = struct
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall(("GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                           "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (path, port, key)).encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(4096)
            if not chunk or len(head) > 65536:
                raise OSError("the browser closed the connection during the WebSocket handshake")
            head += chunk
        header, _, self._buf = head.partition(b"\r\n\r\n")
        lines = header.decode("latin-1").split("\r\n")
        accept = base64.b64encode(hashlib.sha1((key + self.GUID).encode()).digest()).decode()
        if " 101 " not in lines[0] or not any(l.lower().startswith("sec-websocket-accept:") and
                                              l.split(":", 1)[1].strip() == accept for l in lines[1:]):
            raise OSError("WebSocket handshake refused: " + lines[0][:80])
        self.sock.settimeout(None)
        self._lock = threading.Lock()

    def _send_frame(self, opcode, data):
        n, mask = len(data), os.urandom(4)
        head = bytearray([0x80 | opcode])
        if n < 126:
            head.append(0x80 | n)
        elif n < 65536:
            head += bytes([0x80 | 126]) + self._struct.pack(">H", n)
        else:
            head += bytes([0x80 | 127]) + self._struct.pack(">Q", n)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        with self._lock:
            self.sock.sendall(bytes(head) + mask + masked)

    def send(self, text):
        self._send_frame(0x1, text.encode("utf-8"))

    def _read(self, n):
        while len(self._buf) < n:
            chunk = self.sock.recv(1 << 20)
            if not chunk:
                raise OSError("connection closed")
            self._buf += chunk
        data, self._buf = self._buf[:n], self._buf[n:]
        return data

    def recv(self):
        """The next text message, or None when the other side closed."""
        message = b""
        while True:
            b1, b2 = self._read(2)
            fin, opcode, length = b1 & 0x80, b1 & 0x0F, b2 & 0x7F
            if length == 126:
                length = self._struct.unpack(">H", self._read(2))[0]
            elif length == 127:
                length = self._struct.unpack(">Q", self._read(8))[0]
            if length > self.MAX_MESSAGE:
                raise OSError("message too big")
            mask = self._read(4) if b2 & 0x80 else None
            payload = self._read(length)
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:
                return None
            if opcode == 0x9:
                self._send_frame(0xA, payload)
            elif opcode in (0x0, 0x1, 0x2):
                message += payload
                if fin:
                    return message.decode("utf-8", "replace")

    def close(self):
        try:
            self._send_frame(0x8, b"")
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


class BrowserEngine:
    """What the Browser window needs from an engine (Chrome and Firefox implement it). The engine runs in ITS OWN
    process; `emit(kind, **data)` is called from any thread and must only queue work for the GUI thread. Kinds:
    "frame" (a new picture: call take_frame()), "navigated" url, "loading", "loaded", "title" text, "status" text,
    "blocked" url, "newtab" url, "closed"."""
    name = "Engine"

    def __init__(self, emit):
        self.emit = emit
        self.muted = False                                # the Browser's speaker button (applied by set_muted)
        self._mute_id = None                              # id of the "run in every new document" mute script
        self._frame, self._draw_pending, self._flock = None, False, threading.Lock()

    @property
    def alive(self):
        return False

    # ---- frames: keep only the newest one
    def _new_frame(self, data, token=None):
        with self._flock:
            old, self._frame = self._frame, (data, token)
            asked, self._draw_pending = self._draw_pending, True
        if old is not None:
            self.frame_done(old[1])                       # a frame we never drew: acknowledge it at once
        if not asked:
            self.emit("frame")

    def take_frame(self):
        with self._flock:
            frame, self._frame = self._frame, None
            self._draw_pending = False
        return frame

    def frame_done(self, token):
        pass

    # ---- the interface (blocking start; everything else returns at once)
    def start(self, width, height): raise NotImplementedError
    def navigate(self, url): raise NotImplementedError
    def reload(self): raise NotImplementedError
    def resize(self, width, height): raise NotImplementedError
    def mouse(self, kind, x, y, button, clicks, mods): raise NotImplementedError
    def wheel(self, x, y, delta_y, mods): raise NotImplementedError
    def key(self, key, code, text): raise NotImplementedError
    def insert_text(self, text): raise NotImplementedError
    def select_all(self): raise NotImplementedError
    def selection(self, callback): raise NotImplementedError
    def set_muted(self, muted): self.muted = bool(muted)
    def close(self): raise NotImplementedError


class ChromeEngine(BrowserEngine):
    """Chrome / Chromium / Edge / Brave over the DevTools pipe (see ChromeSession)."""
    name = "Chrome"

    def __init__(self, binary, profile_dir, emit):
        super().__init__(emit)
        self.binary, self.profile, self.session = binary, profile_dir, None
        self.log_path = profile_dir.rstrip(os.sep) + ".log"

    @property
    def alive(self):
        return self.session is not None and self.session.alive

    def start(self, width, height):
        kill_stale_engine(self.profile)
        self.session = ChromeSession(self.binary, self.profile, self._on_event, self.log_path)
        try:
            self.session.start()
            self.session.open_page(width, height)
            self.session.call("Page.addScriptToEvaluateOnNewDocument",
                              {"source": "window.open = function(u){ if (u) { location.href = u; } return null; };"})
            added = self.session.call("Page.addScriptToEvaluateOnNewDocument", {"source": mute_source(self.muted)})
            self._mute_id = (added or {}).get("identifier")
            self.session.call("Page.startScreencast", {"format": "png", "everyNthFrame": 1})
        except Exception as e:
            tail = engine_log_tail(self.log_path)
            self.close()
            raise RuntimeError("%s %s%s" % (type(e).__name__, str(e)[:160], (" | Chrome said: " + tail) if tail else ""))

    def _on_event(self, method, params, session_id):
        s = self.session
        if method == "Page.screencastFrame":
            self._new_frame(params.get("data"), params.get("sessionId"))
        elif method in ("Page.frameNavigated", "Page.navigatedWithinDocument"):
            frame = params.get("frame") or {}
            if method == "Page.frameNavigated" and frame.get("parentId"):
                return
            url = str((frame.get("url") if method == "Page.frameNavigated" else params.get("url")) or "")
            if url.startswith(("http://", "https://")):
                self.emit("navigated", url=url)
            elif url.startswith("chrome-error:"):
                self.emit("status", text="Can't reach this page")
            elif url and not url.startswith("about:blank"):
                s.send("Page.navigate", {"url": "about:blank"})       # never leave http(s): file:, chrome:, data: ...
                self.emit("blocked", url=url)
        elif method == "Page.frameStartedLoading":
            self.emit("loading")
        elif method == "Page.loadEventFired":
            self.emit("loaded")
            s.send("Runtime.evaluate", {"expression": "document.title", "returnByValue": True},
                   lambda result, error: self.emit("title", text=((result or {}).get("result") or {}).get("value")))
        elif method == "Page.javascriptDialogOpening":
            s.send("Page.handleJavaScriptDialog", {"accept": params.get("type") in ("alert", "beforeunload")})
            self.emit("status", text="A page dialog was answered automatically: " + str(params.get("message", ""))[:60])
        elif method in ("Target.targetCreated", "Target.targetInfoChanged"):
            info = params.get("targetInfo") or {}
            url = str(info.get("url") or "")
            if info.get("type") == "page" and info.get("targetId") != s.target_id and url.startswith(("http://", "https://")):
                s.send("Target.closeTarget", {"targetId": info.get("targetId")}, page=False)
                self.emit("newtab", url=url)
        elif method == "engine.closed":
            self.emit("closed")

    def frame_done(self, token):
        if token is not None and self.session is not None:
            self.session.send("Page.screencastFrameAck", {"sessionId": token})

    def set_muted(self, muted):
        """Speaker button: the current page now, and every page opened after it."""
        self.muted = bool(muted)
        s = self.session
        if s is None or not s.alive:
            return
        s.send("Runtime.evaluate", {"expression": mute_source(self.muted)})
        if self._mute_id:
            s.send("Page.removeScriptToEvaluateOnNewDocument", {"identifier": self._mute_id})
        s.send("Page.addScriptToEvaluateOnNewDocument", {"source": mute_source(self.muted)},
               lambda result, error: setattr(self, "_mute_id", (result or {}).get("identifier")))

    def navigate(self, url): self.session.send("Page.navigate", {"url": url})
    def reload(self): self.session.send("Page.reload", {})

    def resize(self, width, height):
        self.session.send("Emulation.setDeviceMetricsOverride", {"width": width, "height": height,
                                                                 "deviceScaleFactor": 1, "mobile": False})

    def mouse(self, kind, x, y, button, clicks, mods):
        self.session.send("Input.dispatchMouseEvent", {
            "type": kind, "x": x, "y": y, "button": button, "clickCount": clicks, "modifiers": mods,
            "buttons": 1 if (button == "left" and kind != "mouseReleased") else 0})

    def wheel(self, x, y, delta_y, mods):
        self.session.send("Input.dispatchMouseEvent", {"type": "mouseWheel", "x": x, "y": y, "deltaX": 0,
                                                       "deltaY": delta_y, "modifiers": mods})

    def key(self, key, code, text):
        down = {"type": "keyDown" if text else "rawKeyDown", "key": key, "windowsVirtualKeyCode": code,
                "nativeVirtualKeyCode": code}
        if text:
            down["text"], down["unmodifiedText"] = text, text
        self.session.send("Input.dispatchKeyEvent", down)
        self.session.send("Input.dispatchKeyEvent", {"type": "keyUp", "key": key, "windowsVirtualKeyCode": code,
                                                     "nativeVirtualKeyCode": code})

    def insert_text(self, text): self.session.send("Input.insertText", {"text": text})

    def select_all(self):
        self.session.send("Input.dispatchKeyEvent", {"type": "rawKeyDown", "key": "a", "windowsVirtualKeyCode": 65,
                                                     "commands": ["selectAll"]})

    def selection(self, callback):
        self.session.send("Runtime.evaluate", {"expression": "String(window.getSelection())", "returnByValue": True},
                          lambda result, error: callback(((result or {}).get("result") or {}).get("value")))

    def close(self):
        if self.session is not None:
            self.session.close()


class FirefoxEngine(BrowserEngine):
    """Firefox, headless, driven with WebDriver BiDi over a WebSocket on 127.0.0.1 (Firefox has no pipe mode, so a
    random local port is open while it runs; nothing leaves this machine). Firefox gives no picture stream: the
    page is captured as a screenshot a few times a second while you interact, once a second when idle."""
    name = "Firefox"
    KEYS = {"Enter": "", "Backspace": "", "Tab": "", "Escape": "", "ArrowLeft": "",
            "ArrowUp": "", "ArrowRight": "", "ArrowDown": "", "Delete": "", "Home": "",
            "End": "", "PageUp": "", "PageDown": ""}
    PREFS = (("browser.shell.checkDefaultBrowser", "false"), ("browser.startup.homepage_override.mstone", '"ignore"'),
             ("startup.homepage_welcome_url", '""'), ("browser.aboutwelcome.enabled", "false"),
             ("datareporting.policy.dataSubmissionEnabled", "false"), ("toolkit.telemetry.reportingpolicy.firstRun", "false"),
             ("app.update.auto", "false"), ("app.update.enabled", "false"), ("browser.tabs.warnOnClose", "false"),
             ("browser.sessionstore.resume_from_crash", "false"), ("media.autoplay.default", "5"),
             ("permissions.default.geo", "2"), ("permissions.default.camera", "2"), ("permissions.default.microphone", "2"),
             ("permissions.default.desktop-notification", "2"), ("dom.webnotifications.enabled", "false"))

    def __init__(self, binary, profile_dir, emit):
        super().__init__(emit)
        self.binary, self.profile = binary, profile_dir
        self.log_path = profile_dir.rstrip(os.sep) + ".log"
        self.proc, self.ws, self.ctx = None, None, None
        self._ids, self._pending, self._lock = 0, {}, threading.Lock()
        self._alive, self._busy_until, self._wake, self._last = False, 0.0, threading.Event(), None

    @property
    def alive(self):
        return self._alive and self.proc is not None and self.proc.poll() is None

    # ---- BiDi plumbing
    def _read_loop(self):
        try:
            while True:
                text = self.ws.recv()
                if text is None:
                    break
                try:
                    msg = json.loads(text)
                except ValueError:
                    continue
                if msg.get("type") == "event":
                    try:
                        self._on_event(msg.get("method", ""), msg.get("params") or {})
                    except Exception:
                        pass
                elif "id" in msg:
                    with self._lock:
                        cb = self._pending.pop(msg["id"], None)
                    if cb:
                        try:
                            cb(msg.get("result") if msg.get("type") == "success" else None,
                               None if msg.get("type") == "success" else (msg.get("message") or msg.get("error") or "error"))
                        except Exception:
                            pass
        except (OSError, AttributeError):
            pass
        was, self._alive = self._alive, False
        with self._lock:
            waiting, self._pending = list(self._pending.values()), {}
        for cb in waiting:
            try:
                cb(None, "browser engine closed")
            except Exception:
                pass
        if was:
            self.emit("closed")

    def send(self, method, params=None, callback=None):
        if not self._alive or self.ws is None:
            if callback:
                callback(None, "browser engine closed")
            return
        with self._lock:
            self._ids += 1
            mid = self._ids
            if callback:
                self._pending[mid] = callback
        try:
            self.ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        except (OSError, AttributeError):
            self._alive = False

    def call(self, method, params=None, timeout=20):
        done, box = threading.Event(), []
        self.send(method, params, lambda result, error: (box.append((result, error)), done.set()))
        if not done.wait(timeout) or not box:
            raise TimeoutError(method)
        result, error = box[0]
        if error:
            raise RuntimeError("%s: %s" % (method, str(error)[:200]))
        return result or {}

    # ---- start / stop
    def start(self, width, height):
        import socket
        kill_stale_engine(self.profile)
        os.makedirs(self.profile, mode=0o700, exist_ok=True)
        with open(os.path.join(self.profile, "user.js"), "w") as f:
            f.write("".join('user_pref("%s", %s);\n' % pref for pref in self.PREFS))
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        log = open(self.log_path, "wb")
        try:
            self.proc = subprocess.Popen([self.binary, "--headless", "--no-remote", "--profile", self.profile,
                                          "--remote-debugging-port", str(port), "about:blank"],
                                         stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
        finally:
            log.close()
        _note_pid(self.profile, self.proc.pid)
        try:
            deadline = time.monotonic() + 25
            while True:
                if self.proc.poll() is not None:
                    raise RuntimeError("Firefox exited (code %s)" % self.proc.returncode)
                try:
                    self.ws = MiniWebSocket(port, "/session", timeout=2)
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise RuntimeError("Firefox did not start listening in time")
                    time.sleep(0.25)
            self._alive = True
            threading.Thread(target=self._read_loop, daemon=True).start()
            self.call("session.new", {"capabilities": {}})
            self.call("session.subscribe", {"events": [
                "browsingContext.navigationStarted", "browsingContext.fragmentNavigated", "browsingContext.historyUpdated",
                "browsingContext.load", "browsingContext.contextCreated", "browsingContext.userPromptOpened"]})
            tree = self.call("browsingContext.getTree", {})
            contexts = tree.get("contexts") or []
            if not contexts:
                raise RuntimeError("Firefox has no tab")
            self.ctx = contexts[0]["context"]
            self.resize(width, height)
            try:
                added = self.call("script.addPreloadScript", {"functionDeclaration": "() => {" + mute_source(self.muted) + "}"})
                self._mute_id = (added or {}).get("script")
            except RuntimeError:
                self._mute_id = None                       # no mute button for this Firefox; everything else works
            threading.Thread(target=self._shots, daemon=True).start()
        except Exception as e:
            tail = engine_log_tail(self.log_path)
            self.close()
            raise RuntimeError("%s %s%s" % (type(e).__name__, str(e)[:160], (" | Firefox said: " + tail) if tail else ""))

    def _touch(self, seconds=2.5):
        self._busy_until = time.monotonic() + seconds
        self._wake.set()

    def _shots(self):
        """Screenshots: ~5 per second for a few seconds after anything happens, one per second otherwise."""
        while self._alive:
            self._wake.wait(1.0)
            self._wake.clear()
            while self._alive and time.monotonic() < self._busy_until + 0.01:
                self._shot()
                time.sleep(0.2)
            if self._alive:
                self._shot()

    def _shot(self):
        try:
            data = self.call("browsingContext.captureScreenshot", {"context": self.ctx, "origin": "viewport"}, timeout=15).get("data")
        except (RuntimeError, TimeoutError):
            return
        if data and data != self._last:
            self._last = data
            self._new_frame(data)

    def _on_event(self, method, params):
        ctx = params.get("context")
        url = str(params.get("url") or "")
        self._touch()
        if method == "browsingContext.contextCreated":
            if params.get("parent") is None and ctx != self.ctx and url.startswith(("http://", "https://")):
                self.send("browsingContext.close", {"context": ctx})
                self.emit("newtab", url=url)
        elif method in ("browsingContext.navigationStarted", "browsingContext.fragmentNavigated", "browsingContext.historyUpdated"):
            if ctx != self.ctx:
                if url.startswith(("http://", "https://")):          # a new tab / window: open it here instead
                    self.send("browsingContext.close", {"context": ctx})
                    self.emit("newtab", url=url)
                return
            if url.startswith(("http://", "https://")):
                self.emit("navigated", url=url)
                if method == "browsingContext.navigationStarted":
                    self.emit("loading")
            elif url.startswith(("about:neterror", "about:certerror", "about:blocked")):
                self.emit("status", text="Can't reach this page")
            elif url and not url.startswith("about:blank"):
                self.send("browsingContext.navigate", {"context": self.ctx, "url": "about:blank", "wait": "none"})
                self.emit("blocked", url=url)
        elif method == "browsingContext.load" and ctx == self.ctx:
            self.emit("loaded")
            self.send("script.evaluate", {"expression": "document.title", "target": {"context": self.ctx}, "awaitPromise": False},
                      lambda result, error: self.emit("title", text=((result or {}).get("result") or {}).get("value")))
        elif method == "browsingContext.userPromptOpened":
            self.send("browsingContext.handleUserPrompt", {"context": ctx, "accept": params.get("type") in ("alert", "beforeunload")})
            self.emit("status", text="A page dialog was answered automatically: " + str(params.get("message", ""))[:60])

    # ---- the interface
    def set_muted(self, muted):
        """Speaker button: the current page now, and every page opened after it."""
        self.muted = bool(muted)
        if not self._alive or not self.ctx:
            return
        self.send("script.evaluate", {"expression": mute_source(self.muted), "target": {"context": self.ctx}, "awaitPromise": False})
        if self._mute_id:
            self.send("script.removePreloadScript", {"script": self._mute_id})
        self.send("script.addPreloadScript", {"functionDeclaration": "() => {" + mute_source(self.muted) + "}"},
                  lambda result, error: setattr(self, "_mute_id", (result or {}).get("script")))

    def navigate(self, url):
        self._touch(6)
        self.send("browsingContext.navigate", {"context": self.ctx, "url": url, "wait": "none"})

    def reload(self):
        self._touch(6)
        self.send("browsingContext.reload", {"context": self.ctx, "wait": "none"})

    def resize(self, width, height):
        self._touch()
        self.send("browsingContext.setViewport", {"context": self.ctx, "viewport": {"width": width, "height": height},
                                                  "devicePixelRatio": 1})

    def _actions(self, kind, actions):
        self._touch()
        if kind == "pointer":
            source = {"type": "pointer", "id": "mouse", "parameters": {"pointerType": "mouse"}, "actions": actions}
        else:
            source = {"type": kind, "id": kind, "actions": actions}
        self.send("input.performActions", {"context": self.ctx, "actions": [source]})

    def mouse(self, kind, x, y, button, clicks, mods):
        b = 2 if button == "right" else 0
        move = {"type": "pointerMove", "x": int(x), "y": int(y)}
        if kind == "mousePressed":
            self._actions("pointer", [move, {"type": "pointerDown", "button": b}])
        elif kind == "mouseReleased":
            self._actions("pointer", [move, {"type": "pointerUp", "button": b}])
        else:
            self._actions("pointer", [move])

    def wheel(self, x, y, delta_y, mods):
        self._actions("wheel", [{"type": "scroll", "x": int(x), "y": int(y), "deltaX": 0, "deltaY": int(delta_y)}])

    def key(self, key, code, text):
        value = self.KEYS.get(key) or (text if text and len(text) == 1 else None)
        if value:
            self._actions("key", [{"type": "keyDown", "value": value}, {"type": "keyUp", "value": value}])

    def insert_text(self, text):
        actions = []
        for ch in text[:2000]:
            ch = "" if ch == "\n" else ch
            actions += [{"type": "keyDown", "value": ch}, {"type": "keyUp", "value": ch}]
        if actions:
            self._actions("key", actions)

    def select_all(self):
        mod = "" if sys.platform == "darwin" else ""            # Command on macOS, else Control
        self._actions("key", [{"type": "keyDown", "value": mod}, {"type": "keyDown", "value": "a"},
                              {"type": "keyUp", "value": "a"}, {"type": "keyUp", "value": mod}])

    def selection(self, callback):
        self.send("script.evaluate", {"expression": "String(window.getSelection())", "target": {"context": self.ctx},
                                      "awaitPromise": False},
                  lambda result, error: callback(((result or {}).get("result") or {}).get("value")))

    def close(self):
        self._alive = False
        self._wake.set()
        ws, self.ws = self.ws, None
        if ws is not None:
            ws.close()
        proc, self.proc = self.proc, None
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=4)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass


class BrowserWindow(Window):
    """TermNet Browser. Unlike `surf` (text mode, localhost:8080 only) it opens ANY http / https site, plus the
    built-in pages (home, docs, news, about).

    Engines "Chrome" (Chrome / Chromium / Edge / Brave) and "Firefox": REAL browser engines. They run headless in
    their own process (ChromeEngine: DevTools over a private pipe; FirefoxEngine: WebDriver BiDi over a WebSocket on
    127.0.0.1) and run the page's HTML, CSS and JavaScript; this window only shows their pictures on a canvas and
    forwards the mouse, wheel and keyboard. Nothing of the web page runs inside Python or Tk. Cookies live in a
    per-user profile folder (<home>/.browser_profile, .browser_profile_firefox). The Engine button cycles
    Chrome -> Firefox -> Text.
    Engine "Text": the built-in fallback that shows text and links with a subset of CSS (web-page engine above), no
    JavaScript, images or fonts.
    Only http(s) is ever opened (the address is checked, a navigation to file:, chrome:, ... is stopped).
    Every page visited is logged to the user's .browser_history (root can read it with `surf --audit`)."""
    MAX_LINKS = 150
    app_name = "Browser"
    GOTO_RE = re.compile(r"goto\s+(\S+)")

    def __init__(self, app):
        super().__init__(app, "Browser", 860, 580, 140, 56)
        self.back_stack, self.fwd_stack = [], []
        self.current = None
        self.token = 0
        self._links = 0
        self.link_targets = {}
        self.engine_paths = {"chrome": find_chrome(), "firefox": find_firefox()}
        self.engine_kind = "chrome" if self.engine_paths["chrome"] else ("firefox" if self.engine_paths["firefox"] else "text")
        self.engine, self.engine_ready, self._starting, self._start_token = None, False, False, 0
        self._pending, self._no_remember = None, False
        self._screen_item, self._screen_photo, self._last_move = None, None, 0.0
        self._clicks, self._resize_job, self._mode = 1, None, "text"
        self.muted = False                                 # the speaker button (sound is ON by default)
        bar = tk.Frame(self.body)
        bar.pack(side="top", fill="x", padx=6, pady=6)
        self.bar_frame = bar
        for text, cmd in (("◀", self.go_back), ("▶", self.go_forward),
                          ("Reload", self.reload), ("Home", lambda: self.go("home"))):
            tool_button(bar, text, cmd).pack(side="left", padx=(0, 4))
        self.addr = tk.Entry(bar, relief="flat", font=app.mono, highlightthickness=1)
        self.addr.pack(side="left", fill="x", expand=True, padx=(4, 4), ipady=3)
        tool_button(bar, "Go", lambda: self.go(self.addr.get())).pack(side="left")
        self.btn_sound = tool_button(bar, self.SOUND_ON, self.toggle_sound)
        self.btn_sound.pack(side="left", padx=(6, 0))
        self.btn_engine = tool_button(bar, "Engine: Chrome", self.toggle_engine)
        self.btn_engine.pack(side="left", padx=(6, 0))
        self.addr.bind("<Return>", lambda e: self.go(self.addr.get()))
        self.status = tk.Label(self.body, text="", anchor="w", padx=8)
        self.status.pack(side="bottom", fill="x", pady=(0, 4))
        self.frame = tk.Frame(self.body)
        self.frame.pack(side="top", fill="both", expand=True)
        self.sb = tk.Scrollbar(self.frame)
        self.sb.pack(side="right", fill="y")
        self.view = tk.Text(self.frame, wrap="word", state="disabled", borderwidth=0, padx=20, pady=14,
                            cursor="arrow", height=4, width=20, yscrollcommand=self.sb.set)
        self.view.pack(side="left", fill="both", expand=True)
        self.sb.config(command=self.view.yview)
        self.screen = tk.Canvas(self.frame, highlightthickness=0, bg="#ffffff", takefocus=1, cursor="arrow")
        self._bind_screen()
        self.f_body = tkfont.Font(root=app.root, family="Helvetica", size=14)
        self.f_h1 = tkfont.Font(root=app.root, family="Helvetica", size=24, weight="bold")
        self.f_h2 = tkfont.Font(root=app.root, family="Helvetica", size=17, weight="bold")
        self.f_link = tkfont.Font(root=app.root, family="Helvetica", size=14, underline=True)
        self.view.tag_bind("link", "<Enter>", lambda e: self.view.configure(cursor="hand2"))
        self.view.tag_bind("link", "<Leave>", lambda e: self.view.configure(cursor="arrow"))
        self.view.tag_bind("weblink", "<Enter>", lambda e: self.view.configure(cursor="hand2"))
        self.view.tag_bind("weblink", "<Leave>", lambda e: self.view.configure(cursor="arrow"))
        self._page_mode = False              # True while a real web page (with its own colours) is shown
        self._dyn_tags, self._web_fonts, self._style_tags = [], {}, {}
        self._sync_engine_button()
        self.apply_theme()
        self.go("home")

    def apply_content_theme(self):
        if not hasattr(self, "view"):
            return
        t, c = TERM_THEMES[self.app.theme], CHROME[self.app.theme]
        self.body.configure(bg=c["panel"])
        self.bar_frame.configure(bg=c["panel"])
        for w in self.bar_frame.winfo_children():
            if getattr(w, "_tool", False):
                w.configure(bg=c["btn"], fg=c["btn_fg"])
        self.addr.configure(bg=c["field"], fg=c["panel_fg"], insertbackground=c["panel_fg"],
                            highlightbackground=c["border"], highlightcolor=c["accent"])
        self.status.configure(bg=c["panel"], fg=c["sub_fg"])
        if not self._page_mode:              # a real page keeps its own colours until the next page
            self.view.configure(bg=t["bg"], fg=t["fg"], selectbackground=t["select"],
                                inactiveselectbackground=t["select"], font=self.f_body)
        self.view.tag_configure("h1", font=self.f_h1, spacing3=8)
        self.view.tag_configure("h2", font=self.f_h2, spacing1=10, spacing3=4)
        self.view.tag_configure("mono", font=self.app.mono)
        self.view.tag_configure("dim", foreground=c["sub_fg"])
        self.view.tag_configure("err", foreground=c["error"])
        self.view.tag_configure("link", foreground=c["accent"], font=self.f_link)

    # ---- rendering (all text is stripped of control characters first)
    def _clean(self, text):
        return self.app.term._strip_control(text)

    def _begin(self, page=False):
        self._show_text()
        self._links = 0
        self.link_targets = {}                       # link tag -> address it opens
        self.view.configure(state="normal")
        self.view.delete("1.0", "end")
        if self._dyn_tags:
            self.view.tag_delete(*self._dyn_tags)    # the styles of the previous web page
        self._dyn_tags, self._style_tags = [], {}
        if self._page_mode != page:
            self._page_mode = page
            self.apply_content_theme()

    def _end(self):
        self.view.configure(state="disabled")
        self.view.yview_moveto(0)

    def _put(self, text, *tags):
        self.view.insert("end", text, tags)

    def _put_link(self, label, target):
        self._links += 1
        tag = "link%d" % self._links
        self.view.insert("end", label, ("link", tag))
        self.link_targets[tag] = target
        self.view.tag_bind(tag, "<Button-1>", lambda e, t=target: self.go(t))

    def _render_mock(self, key):
        page = core.MOCK_PAGES[key]
        self._begin()
        self._put(page["title"] + "\n", "h1")
        for line in page["body"]:
            pos = 0
            for m in self.GOTO_RE.finditer(line):
                self._put(line[pos:m.start()], "mono")
                self._put_link("goto " + m.group(1), m.group(1))
                pos = m.end()
            self._put(line[pos:] + "\n", "mono")
        self._end()

    def _web_font(self, family, points, bold, italic):
        key = (family, points, bold, italic)
        font = self._web_fonts.get(key)
        if font is None:
            if len(self._web_fonts) >= 80:
                return self.f_body
            name = {"mono": self.app.mono.cget("family"), "serif": "Times"}.get(family, "Helvetica")
            font = tkfont.Font(root=self.app.root, family=name, size=points,
                               weight="bold" if bold else "normal", slant="italic" if italic else "roman")
            self._web_fonts[key] = font
        return font

    def _style_tag(self, key):
        """The Tk text tag for one computed page style (created on first use, at most 300 per page)."""
        tag = self._style_tags.get(key)
        if tag is None:
            if len(self._style_tags) >= 300:
                return None
            fg, bg, bold, italic, under, strike, points, family, align = key
            tag = "ws%d" % len(self._style_tags)
            options = dict(foreground=fg, font=self._web_font(family, points, bold, italic))
            if bg:
                options["background"] = bg
            if under:
                options["underline"] = True
            if strike:
                options["overstrike"] = True
            if align:
                options["justify"] = align
            self.view.tag_configure(tag, **options)
            self._style_tags[key] = tag
            self._dyn_tags.append(tag)
        return tag

    def _render_page(self, page):
        """Draw a WebPage (see fetch_web_page): runs of text with their computed colours, fonts and links."""
        self._begin(page=True)
        self.view.configure(bg=page.bg, fg=page.fg, selectbackground="#b3d4fc", inactiveselectbackground="#b3d4fc",
                            font=self.f_body)
        self.view.tag_raise("sel")
        bound = {}
        for text, key, link in page.runs:
            tags = []
            if key is not None:
                st = self._style_tag(key)
                if st:
                    tags.append(st)
            target = page.links.get(link) if link else None
            if target:
                ltag = bound.get(link)
                if ltag is None:
                    self._links += 1
                    ltag = bound[link] = "wl%d" % self._links
                    self._dyn_tags.append(ltag)
                    openable = core.Terminal._web_url(target) is not None
                    if openable:
                        self.link_targets[ltag] = target
                    self.view.tag_bind(ltag, "<Button-1>", lambda e, t=target: self._open_link(t))
                tags += ["weblink", ltag]
            self.view.insert("end", self._clean(text), tuple(tags))
        if not page.runs:
            self.view.insert("end", "(this page has no readable text)", ())
        if page.truncated:
            self.view.insert("end", "\n\n(the page was cut here: it is too big to show in full)", ())
        self._end()

    def _open_link(self, target):
        if core.Terminal._web_url(target) is not None:
            self.go(target)
        elif target.startswith("#"):
            self.status.configure(text="Page anchors are not supported")
        else:
            self.status.configure(text="Cannot open here: " + self._clean(target)[:80])

    def _render_error(self, message):
        self._begin()
        self._put("Can't open this page\n", "h1")
        self._put(self._clean(message) + "\n\n", "err")
        self._put("Built-in pages:  ")
        for i, name in enumerate(sorted(core.MOCK_PAGES)):
            self._put_link(name, name)
            self._put("  ")
        self._put("\nOr type any web address (for example example.com).\n", "dim")
        self._end()

    # ---- navigation
    def go(self, address, remember=True):
        address = (address or "").strip()
        if not address:
            return
        if address in core.MOCK_PAGES:
            self.token += 1
            self._render_mock(address)
            self.status.configure(text="Done")
            self._commit(address, remember)
        elif core.Terminal._web_url(address) is not None:
            if self.engine_kind != "text" and self.engine_paths.get(self.engine_kind):
                self._go_engine(address, remember)
            else:
                self._start_fetch(address, remember)
        else:
            self.token += 1
            self._render_error("'%s' is not a valid web address. Only http:// and https:// "
                               "sites and the built-in pages can be opened." % address[:200])
            self.status.configure(text="Address not valid")

    def _start_fetch(self, address, remember):
        self.token += 1
        token = self.token
        self.status.configure(text="Loading %s ..." % address)
        term, events = self.app.term, self.app.events

        def work():
            try:
                result, error = fetch_web_page(term, address)
            except Exception as e:                       # a bug here must never leave "Loading" forever
                result, error = None, "browser: could not show this page (%s)" % type(e).__name__
            events.put(("call", lambda: self._fetched(token, address, remember, result, error)))
        threading.Thread(target=work, daemon=True).start()

    def _fetched(self, token, address, remember, result, error):
        if token != self.token or not self.winfo_exists():
            return                                   # a newer page was requested, or the window is gone
        if error:
            self._render_error(error)
            self.status.configure(text="Could not load the page")
            return
        address = result.final_url or address            # after redirects: where we really are
        self._render_page(result)
        extra = ", %d stylesheet%s applied" % (result.sheets_used, "" if result.sheets_used == 1 else "s") if result.sheets_used else ""
        self.status.configure(text="HTTP %s%s" % (result.status, extra))
        self._commit(address, remember)
        if result.title:
            self.set_title("Browser — " + self._clean(result.title)[:60])

    def _commit(self, address, remember):
        if remember and self.current is not None and self.current != address:
            self.back_stack.append(self.current)
            self.fwd_stack.clear()
        self.current = address
        self.addr.delete(0, "end")
        self.addr.insert(0, address)
        self.set_title("Browser — " + address)
        user = self.app.term.current_user
        if user:
            self.app.term._log_browser_visit(user, address)     # same history file as `surf`

    def go_back(self):
        if self.back_stack:
            target = self.back_stack.pop()
            if self.current is not None:
                self.fwd_stack.append(self.current)
            self.go(target, remember=False)

    def go_forward(self):
        if self.fwd_stack:
            target = self.fwd_stack.pop()
            if self.current is not None:
                self.back_stack.append(self.current)
            self.go(target, remember=False)

    def reload(self):
        if self.current:
            if self._mode == "screen" and self._engine_live():
                self.status.configure(text="Reloading...")
                self.engine.reload()
            else:
                self.go(self.current, remember=False)


    # ---- engines: Chrome and Firefox run in their own process (see BrowserEngine); "text" is the built-in fallback
    ENGINE_LABELS = {"chrome": "Chrome", "firefox": "Firefox", "text": "Text"}
    PROFILES = {"chrome": ".browser_profile", "firefox": ".browser_profile_firefox"}

    def available_engines(self):
        return [k for k in ("chrome", "firefox") if self.engine_paths.get(k)] + ["text"]

    SOUND_ON = "\U0001F50A Sound" if tk.TkVersion >= 8.6 else "Sound: on"
    SOUND_OFF = "\U0001F507 Muted" if tk.TkVersion >= 8.6 else "Sound: off"

    def _engine_live(self):
        return self.engine is not None and self.engine.alive and self.engine_ready

    def toggle_sound(self):
        """The speaker button. The page's sound comes out of the engine's own process (Chrome / Firefox), not out of
        this window; the text engine has none."""
        if self.engine_kind == "text" and not self._engine_live():
            self.status.configure(text="The text engine plays no sound. Choose Chrome or Firefox with the Engine button.")
            return
        self.muted = not self.muted
        self.btn_sound.configure(text=self.SOUND_OFF if self.muted else self.SOUND_ON)
        if self.engine is not None:
            self.engine.set_muted(self.muted)

    def _sync_engine_button(self):
        self.btn_engine.configure(text="Engine: " + self.ENGINE_LABELS[self.engine_kind])

    def _profile_dir(self, kind):
        user = self.app.desktop_user
        return os.path.join(self.app.term._user_home(user), self.PROFILES[kind]) if user else None

    def _stop_engine(self):
        engine, self.engine, self.engine_ready = self.engine, None, False
        self._start_token += 1                         # an engine that is still starting is closed when it arrives
        self._starting = False
        if engine is not None:
            threading.Thread(target=engine.close, daemon=True).start()      # never wait for a browser on the GUI thread

    def set_engine(self, kind):
        if kind not in self.available_engines():
            return False
        if kind != self.engine_kind:
            self._stop_engine()
            self.engine_kind = kind
            self._sync_engine_button()
            if self.current and self.current not in core.MOCK_PAGES and core.Terminal._web_url(self.current) is not None:
                self.go(self.current, remember=False)
        return True

    def toggle_engine(self):
        """Engine button: Chrome -> Firefox -> Text -> ... (only the engines that are installed)."""
        avail = self.available_engines()
        if len(avail) == 1:
            self.app.alert("Browser", "Google Chrome (or Chromium, Edge, Brave) and Firefox were not found, so only the "
                                      "built-in text engine is available. Install one of them to browse with a real "
                                      "engine that runs JavaScript and shows pages like that browser.")
            return
        self.set_engine(avail[(avail.index(self.engine_kind) + 1) % len(avail)])

    def _show_screen(self):
        if self._mode != "screen":
            self._mode = "screen"
            self.sb.pack_forget()
            self.view.pack_forget()
            self.screen.pack(fill="both", expand=True)

    def _show_text(self):
        if self._mode != "text":
            self._mode = "text"
            self.screen.pack_forget()
            self.sb.pack(side="right", fill="y")
            self.view.pack(side="left", fill="both", expand=True)

    def _go_engine(self, address, remember):
        url = core.Terminal._web_url(address)
        self.token += 1
        self._no_remember = not remember
        self._show_screen()
        self.addr.delete(0, "end")
        self.addr.insert(0, address)
        self.status.configure(text="Loading %s ..." % address[:80])
        if self._engine_live():
            self.engine.navigate(url)
        else:
            self._pending = (address, remember, url)
            if not self._starting:
                self._start_engine()

    def _start_engine(self):
        kind = self.engine_kind
        self._starting = True
        self._start_token += 1
        token = self._start_token
        self.status.configure(text="Starting %s..." % self.ENGINE_LABELS[kind])
        self.update_idletasks()
        w, h = max(400, self.screen.winfo_width()), max(300, self.screen.winfo_height())
        events, box = self.app.events, []

        def emit(kind_, **data):                          # any thread: hand over to the GUI thread
            events.put(("call", lambda: self._engine_signal(box[0], kind_, data)))
        cls = ChromeEngine if kind == "chrome" else FirefoxEngine
        engine = cls(self.engine_paths[kind], self._profile_dir(kind), emit)
        engine.muted = self.muted                         # start muted if the speaker button says so
        box.append(engine)
        self.engine, self.engine_ready = engine, False

        def boot():
            error = None
            try:
                engine.start(w, h)
            except Exception as e:
                error = str(e)[:400] or type(e).__name__
            events.put(("call", lambda: self._engine_started(engine, token, kind, error)))
        threading.Thread(target=boot, daemon=True).start()

    def _engine_started(self, engine, token, kind, error):
        if token != self._start_token or not self.winfo_exists():
            threading.Thread(target=engine.close, daemon=True).start()
            return
        self._starting = False
        pending, self._pending = self._pending, None
        if error:
            threading.Thread(target=engine.close, daemon=True).start()
            self.engine, self.engine_ready = None, False
            self.engine_kind = "text"
            self._sync_engine_button()
            if pending:
                self._start_fetch(pending[0], pending[1])
            self.status.configure(text="%s could not be started: using the text engine" % self.ENGINE_LABELS[kind])
            log = getattr(engine, "log_path", None)
            self.after(60, lambda: self.app.alert(
                "Browser", "%s could not be started, so the built-in text engine is used instead.\n\n%s%s" % (
                    self.ENGINE_LABELS[kind], error[:300], ("\n\nLog: " + log) if log else "")))
            return
        self.engine_ready = True
        if pending:
            engine.navigate(pending[2])

    def _engine_signal(self, engine, kind, data):
        if not self.winfo_exists():
            return
        if kind == "closed":
            if engine is self.engine:
                self.engine, self.engine_ready = None, False
                self.status.configure(text="The browser engine stopped. Reload to start it again.")
            return
        if engine is not self.engine:
            if kind == "frame":
                engine.take_frame()                       # not ours any more: just drain it
            return
        if kind == "frame":
            self._draw_frame(engine)
        elif kind == "navigated":
            self._engine_navigated(data["url"])
        elif kind == "loading":
            self.status.configure(text="Loading...")
        elif kind == "loaded":
            self.status.configure(text="Done")
        elif kind == "title":
            self._set_page_title(data.get("text"))
        elif kind == "status":
            self.status.configure(text=self._clean(str(data.get("text", "")))[:120])
        elif kind == "blocked":
            self.status.configure(text="Blocked: only http and https pages can be opened")
        elif kind == "newtab":
            self._go_engine(data["url"], True)             # a link that wants a new tab opens in this window

    def _draw_frame(self, engine):
        frame = engine.take_frame()
        if frame is None:
            return
        data, token = frame
        try:
            if self._mode == "screen":
                photo = tk.PhotoImage(data=data)
                if self._screen_item is None or not self.screen.find_withtag("page"):
                    self._screen_item = self.screen.create_image(0, 0, image=photo, anchor="nw", tags=("page",))
                else:
                    self.screen.itemconfigure(self._screen_item, image=photo)
                self._screen_photo = photo
        except (tk.TclError, TypeError):
            pass
        finally:
            engine.frame_done(token)

    def _engine_navigated(self, url):
        remember, self._no_remember = not self._no_remember, False
        self._commit(url, remember)

    def _set_page_title(self, title):
        if isinstance(title, str) and title.strip() and self.winfo_exists():
            self.set_title("Browser \u2014 " + self._clean(title.strip())[:60])

    # ---- the person's mouse and keyboard go to the page
    KEYMAP = {"Return": ("Enter", 13, "\r"), "BackSpace": ("Backspace", 8, None), "Tab": ("Tab", 9, None),
              "Escape": ("Escape", 27, None), "Left": ("ArrowLeft", 37, None), "Up": ("ArrowUp", 38, None),
              "Right": ("ArrowRight", 39, None), "Down": ("ArrowDown", 40, None), "Delete": ("Delete", 46, None),
              "Home": ("Home", 36, None), "End": ("End", 35, None), "Prior": ("PageUp", 33, None),
              "Next": ("PageDown", 34, None)}

    def _bind_screen(self):
        sc = self.screen
        sc.bind("<ButtonPress-1>", lambda e: self._mouse("mousePressed", e, "left", 1))
        sc.bind("<Double-Button-1>", lambda e: self._mouse("mousePressed", e, "left", 2))
        sc.bind("<ButtonRelease-1>", lambda e: self._mouse("mouseReleased", e, "left", self._clicks))
        sc.bind("<B1-Motion>", lambda e: self._mouse("mouseMoved", e, "left", 0))
        sc.bind("<Motion>", self._hover)
        for n in (2, 3):
            sc.bind("<ButtonPress-%d>" % n, lambda e: self._mouse("mousePressed", e, "right", 1))
            sc.bind("<ButtonRelease-%d>" % n, lambda e: self._mouse("mouseReleased", e, "right", 1))
        sc.bind("<MouseWheel>", self._wheel)
        sc.bind("<Key>", self._key)
        sc.bind("<Configure>", lambda e: self._schedule_resize())

    @staticmethod
    def _mods(event):
        state = int(event.state) if isinstance(event.state, int) else 0
        return (8 if state & 0x1 else 0) | (2 if state & 0x4 else 0) | (4 if state & 0x8 else 0) | (1 if state & 0x10 else 0)

    def _mouse(self, kind, event, button, clicks):
        if not self._engine_live() or self._mode != "screen":
            return
        if kind == "mousePressed":
            self.screen.focus_set()
            self._clicks = clicks
        self.engine.mouse(kind, event.x, event.y, button, clicks, self._mods(event))

    def _hover(self, event):
        now = time.monotonic()
        if now - self._last_move < 0.06 or not self._engine_live() or self._mode != "screen":
            return
        self._last_move = now
        self.engine.mouse("mouseMoved", event.x, event.y, "none", 0, self._mods(event))

    def _wheel(self, event):
        if not self._engine_live() or self._mode != "screen":
            return
        d = event.delta
        self.engine.wheel(event.x, event.y, -d if abs(d) >= 50 else -d * 20, self._mods(event))   # Tk on macOS: small steps

    def _key(self, event):
        if not self._engine_live() or self._mode != "screen":
            return None
        engine = self.engine
        state = int(event.state) if isinstance(event.state, int) else 0
        keysym, ch = event.keysym, event.char
        if state & 0x4 or state & 0x8:                      # Control / Command shortcuts
            k = keysym.lower()
            if k == "v":
                try:
                    engine.insert_text(self.clipboard_get()[:20000])
                except tk.TclError:
                    pass
            elif k in ("c", "x"):
                def got(value):
                    if isinstance(value, str) and value:
                        def put():
                            self.clipboard_clear()
                            self.clipboard_append(value)
                        self.app.events.put(("call", put))
                engine.selection(got)
                if k == "x":
                    engine.key("Backspace", 8, None)
            elif k == "a":
                engine.select_all()
            elif k == "l":
                self.focus_address()
            elif k == "r":
                self.reload()
            return "break"
        if keysym in self.KEYMAP:
            key, code, text = self.KEYMAP[keysym]
            engine.key(key, code, text)
        elif len(ch) == 1 and ord(ch) >= 32 and ch != "\x7f":
            engine.key(ch, ord(ch.upper()) if ord(ch) < 128 else 0, ch)
        return "break"

    def _schedule_resize(self):
        if self._resize_job is None and self._engine_live():
            self._resize_job = self.after(200, self._resize_engine)

    def _resize_engine(self):
        self._resize_job = None
        if self._engine_live() and self.winfo_exists() and self._mode == "screen":
            self.engine.resize(max(400, self.screen.winfo_width()), max(300, self.screen.winfo_height()))

    def clear_data(self):
        """Forget cookies, logins and cache: stop the engine and delete the profile folders."""
        if not self.app.confirm("Clear Browsing Data", "Delete the cookies, logins and cache of this browser?", "Clear"):
            return
        self._stop_engine()
        folders = [self._profile_dir(k) for k in self.PROFILES]

        def work():
            time.sleep(0.5)
            for folder in folders:
                if folder and os.path.isdir(folder):
                    shutil.rmtree(folder, ignore_errors=True)
        threading.Thread(target=work, daemon=True).start()
        self.status.configure(text="Browsing data cleared")

    def destroy_window(self):
        self._stop_engine()
        super().destroy_window()

    def focus_address(self):
        self.addr.focus_set()
        self.addr.selection_range(0, "end")

    def menus(self):
        return [("File", [("Open Location...", self.focus_address), ("Reload", self.reload), None,
                          ("Clear Browsing Data...", self.clear_data)]),
                ("History", [("Back", self.go_back), ("Forward", self.go_forward), None,
                             ("Home", lambda: self.go("home"))])]


class PhotosWindow(Window):
    """Photos: every picture in the user's home folder (not hidden, no symlinks), as a library of thumbnails and
    a viewer. Pictures are converted / scaled on helper threads (macOS: `sips`), cached in <home>/.photos_cache."""
    app_name = "Photos"
    CELL_W, CELL_H, THUMB_W, THUMB_H = 156, 138, 140, 100

    def __init__(self, app, start=None):
        super().__init__(app, "Photos", 880, 600, 150, 70)
        self.files = []                       # [(relative name, real path)]
        self.thumbs = {}                      # real path -> PhotoImage (or None if it cannot be shown)
        self.index = None                     # None: the library; else the picture shown in the viewer
        self.photo = None                     # the viewer's PhotoImage
        self._want = None
        self._scanning = False
        self._redraw_job = self._view_job = None
        bar = tk.Frame(self.body)
        bar.pack(side="top", fill="x", padx=6, pady=6)
        self.bar_frame = bar
        self.btn_back = tool_button(bar, "◀ Library", self.show_library)
        self.btn_prev = tool_button(bar, "◀", lambda: self.step(-1))
        self.btn_next = tool_button(bar, "▶", lambda: self.step(1))
        self.btn_refresh = tool_button(bar, "Refresh", self.scan)
        self.title_lab = tk.Label(bar, text="", anchor="w", padx=10)
        self.status = tk.Label(self.body, text="", anchor="w", padx=8)
        self.status.pack(side="bottom", fill="x", pady=(0, 4))          # packed before the stage so it keeps its height
        self.stage = tk.Frame(self.body)
        self.stage.pack(side="top", fill="both", expand=True)
        self.grid_frame = tk.Frame(self.stage)
        self.sb = tk.Scrollbar(self.grid_frame)
        self.sb.pack(side="right", fill="y")
        self.gv = tk.Canvas(self.grid_frame, highlightthickness=0, yscrollcommand=self.sb.set)
        self.gv.pack(side="left", fill="both", expand=True)
        self.sb.config(command=self._yview)
        self.viewer = tk.Canvas(self.stage, highlightthickness=0, takefocus=1)
        self.gv.bind("<Configure>", lambda e: self._schedule_draw())
        self.gv.bind("<ButtonPress-1>", self._grid_click)
        self.gv.bind("<MouseWheel>", lambda e: self._yview("scroll", -1 if e.delta > 0 else 1, "units"))
        self.viewer.bind("<Configure>", lambda e: self._schedule_view())
        self.viewer.bind("<Left>", lambda e: self.step(-1))
        self.viewer.bind("<Right>", lambda e: self.step(1))
        self.viewer.bind("<Escape>", lambda e: self.show_library())
        self.viewer.bind("<ButtonPress-1>", lambda e: self.viewer.focus_set())
        self.apply_theme()
        self.show_library()
        if start:
            self._want = os.path.realpath(start)
        self.scan()

    # ---- theme and chrome
    def apply_content_theme(self):
        if not hasattr(self, "gv"):
            return
        c, t = CHROME[self.app.theme], TERM_THEMES[self.app.theme]
        self.body.configure(bg=c["panel"])
        self.bar_frame.configure(bg=c["panel"])
        for w in self.bar_frame.winfo_children():
            if getattr(w, "_tool", False):
                w.configure(bg=c["btn"], fg=c["btn_fg"])
        self.title_lab.configure(bg=c["panel"], fg=c["panel_fg"], font=("Helvetica", 12, "bold"))
        self.status.configure(bg=c["panel"], fg=c["sub_fg"])
        self.stage.configure(bg=c["panel"])
        self.grid_frame.configure(bg=t["bg"])
        self.gv.configure(bg=t["bg"])
        self.viewer.configure(bg="#0c0c0e")
        self._schedule_draw()

    def _toolbar(self):
        for w in (self.btn_back, self.btn_prev, self.btn_next, self.btn_refresh, self.title_lab):
            w.pack_forget()
        if self.index is None:
            self.btn_refresh.pack(side="left", padx=(0, 4))
            self.title_lab.pack(side="left", fill="x", expand=True)
        else:
            for w in (self.btn_back, self.btn_prev, self.btn_next):
                w.pack(side="left", padx=(0, 4))
            self.title_lab.pack(side="left", fill="x", expand=True)

    # ---- finding the pictures (helper thread)
    def scan(self):
        if self._scanning or not self.winfo_exists():
            return
        self._scanning = True
        self.status.configure(text="Looking for pictures...")
        self.app._bg(self.app.photo_files, self._scanned)

    def _scanned(self, result):
        self._scanning = False
        if not self.winfo_exists():
            return
        self.files = result or []
        if self._want:
            want, self._want = self._want, None
            for i, (_, real) in enumerate(self.files):
                if real == want:
                    self.open_index(i)
                    break
            else:
                extra = self.app.photo_entry(want)
                if extra:
                    self.files.append(extra)
                    self.open_index(len(self.files) - 1)
        n = len(self.files)
        self.status.configure(text="%d picture%s" % (n, "" if n == 1 else "s") if n else
                              "No pictures yet: copy .png .jpg .heic ... files into your home folder")
        self._schedule_draw()
        if self.index is not None and self.index >= n:
            self.show_library()

    # ---- the library grid
    def _yview(self, *args):
        self.gv.yview(*args)
        self._request_visible()

    def _schedule_draw(self):
        if self._redraw_job is None and self.winfo_exists():
            self._redraw_job = self.after(60, self._draw_grid)

    def _cols(self):
        return max(1, self.gv.winfo_width() // self.CELL_W)

    def _draw_grid(self):
        self._redraw_job = None
        if not self.winfo_exists():
            return
        t, c = TERM_THEMES[self.app.theme], CHROME[self.app.theme]
        self.gv.delete("all")
        cols = self._cols()
        for i, (name, real) in enumerate(self.files):
            r, q = divmod(i, cols)
            x, y = q * self.CELL_W + 8, r * self.CELL_H + 8
            tag = "p%d" % i
            self.gv.create_rectangle(x, y, x + self.THUMB_W + 8, y + self.THUMB_H + 8, fill=c["field"], outline=c["border"], tags=(tag,))
            img = self.thumbs.get(real, False)              # False: not asked / still being made, None: cannot be shown
            if img:
                self.gv.create_image(x + 4 + self.THUMB_W // 2, y + 4 + self.THUMB_H // 2, image=img, tags=(tag,))
            else:
                self.gv.create_text(x + 4 + self.THUMB_W // 2, y + 4 + self.THUMB_H // 2, text="…" if img is False else "?",
                                      fill=c["sub_fg"], font=("Helvetica", 18), tags=(tag,))
            label = os.path.basename(name)
            label = label if len(label) <= 20 else label[:19] + "…"
            self.gv.create_text(x + 4 + self.THUMB_W // 2, y + self.THUMB_H + 20, text=label, fill=t["fg"],
                                  font=("Helvetica", 11), tags=(tag,))
        rows = max(1, int(math.ceil(len(self.files) / float(cols))))
        self.gv.configure(scrollregion=(0, 0, cols * self.CELL_W, rows * self.CELL_H + 12))
        self._request_visible()

    def _request_visible(self):
        """Ask for the thumbnails of the rows on screen (and one screen below): not all 400 at once."""
        if self.index is not None or not self.files:
            return
        cols = self._cols()
        top = int(self.gv.canvasy(0) // self.CELL_H)
        bottom = int((self.gv.canvasy(0) + 2 * self.gv.winfo_height()) // self.CELL_H) + 1
        for i in range(max(0, top * cols), min(len(self.files), (bottom + 1) * cols)):
            real = self.files[i][1]
            if real not in self.thumbs:
                self.thumbs[real] = False
                self.app.picture_image(real, self.THUMB_W, self.THUMB_H, False, lambda img, real=real: self._thumb_ready(real, img))

    def _thumb_ready(self, real, img):
        if not self.winfo_exists():
            return
        self.thumbs[real] = img                              # a PhotoImage, or None when it cannot be shown
        self._schedule_draw()

    def _grid_click(self, event):
        x, y = self.gv.canvasx(event.x), self.gv.canvasy(event.y)
        cols = self._cols()
        q, r = int(x // self.CELL_W), int(y // self.CELL_H)
        i = r * cols + q
        if 0 <= q < cols and 0 <= i < len(self.files):
            self.open_index(i)

    # ---- the viewer
    def open_index(self, i):
        if not 0 <= i < len(self.files):
            return
        self.index = i
        self.grid_frame.pack_forget()
        self.viewer.pack(fill="both", expand=True)
        self.viewer.focus_set()
        self._toolbar()
        self.update_idletasks()
        self._show_picture()

    def show_library(self):
        self.index, self.photo = None, None
        self.viewer.pack_forget()
        self.grid_frame.pack(fill="both", expand=True)
        self._toolbar()
        self.title_lab.configure(text="Library")
        self.set_title("Photos")
        n = len(self.files)
        if n:
            self.status.configure(text="%d picture%s" % (n, "" if n == 1 else "s"))
        self._schedule_draw()

    def step(self, d):
        if self.index is not None and self.files:
            self.open_index((self.index + d) % len(self.files))

    def _schedule_view(self):
        if self.index is not None and self._view_job is None and self.winfo_exists():
            self._view_job = self.after(120, self._show_picture)

    def _show_picture(self):
        self._view_job = None
        if self.index is None or not self.winfo_exists() or not self.files:
            return
        name, real = self.files[self.index]
        w, h = max(100, self.viewer.winfo_width()), max(100, self.viewer.winfo_height())
        self.title_lab.configure(text="%s    (%d of %d)" % (os.path.basename(name), self.index + 1, len(self.files)))
        self.set_title("Photos — " + os.path.basename(name))
        try:
            size = os.path.getsize(real)
            self.status.configure(text="%s  ·  %s" % (name, human_size(size)))
        except OSError:
            pass
        self.viewer.delete("all")
        self.viewer.create_text(w // 2, h // 2, text="Loading...", fill="#c8c8ce", font=("Helvetica", 16), tags=("msg",))
        mine = self.index

        def ready(img):
            if not self.winfo_exists() or self.index != mine:
                return
            self.viewer.delete("all")
            if img is None:
                self.viewer.create_text(w // 2, h // 2, text="This picture cannot be shown", fill="#c8c8ce", font=("Helvetica", 16))
                return
            self.photo = img
            self.viewer.create_image(max(100, self.viewer.winfo_width()) // 2, max(100, self.viewer.winfo_height()) // 2, image=img)
        self.app.picture_image(real, w - 8, h - 8, True, ready)

    def open_path(self, path):
        """Open a picture (a real path inside the user's home) in the viewer."""
        self._want = os.path.realpath(path)
        if not self._scanning and self.files:
            self._scanned(self.files)
        elif not self._scanning:
            self.scan()

    def menus(self):
        return [("File", [("Refresh", self.scan), ("Back to Library", self.show_library)]),
                ("View", [("Previous Picture", lambda: self.step(-1)), ("Next Picture", lambda: self.step(1))])]


class MessagesWindow(Window):
    """Messages: the messenger (chat.py) as a desktop app. Conversations on the left, the thread and a text field on
    the right; users of this host and users of paired hosts (user@host). All reading and sending goes through
    chat.ChatStore on a helper thread; the window only polls the user's message file (one stat) every 1.5 s."""
    app_name = "Messages"
    POLL_MS = 1500

    def __init__(self, app):
        super().__init__(app, "Messages", 760, 500, 170, 90)
        self.peer = None
        self.convs = []
        self._stamp = None
        self._poll_job = None
        self._busy = False
        self._store = None
        self.user = app.desktop_user
        bar = tk.Frame(self.body)
        bar.pack(side="top", fill="x", padx=6, pady=6)
        self.bar_frame = bar
        tool_button(bar, "New", self.new_message).pack(side="left", padx=(0, 4))
        tool_button(bar, "Block", lambda: self._block(True)).pack(side="left", padx=(0, 4))
        tool_button(bar, "Unblock", lambda: self._block(False)).pack(side="left", padx=(0, 4))
        tool_button(bar, "Delete chat", self.delete_chat).pack(side="left", padx=(0, 4))
        tool_button(bar, "Attach file", self.attach_file).pack(side="left", padx=(0, 4))
        tool_button(bar, "Save file", self.save_file).pack(side="left", padx=(0, 4))
        self.info = tk.Label(bar, text="", anchor="e", padx=8)
        self.info.pack(side="right", fill="x", expand=True)
        self.status = tk.Label(self.body, text="", anchor="w", padx=8)
        self.status.pack(side="bottom", fill="x", pady=(0, 4))
        entry_row = tk.Frame(self.body)
        entry_row.pack(side="bottom", fill="x", padx=6, pady=(0, 4))
        self.entry_row = entry_row
        self.entry = tk.Entry(entry_row, relief="flat", highlightthickness=1)
        self.entry.pack(side="left", fill="x", expand=True, ipady=4)
        self.entry.bind("<Return>", lambda e: self.send())
        self.send_btn = tool_button(entry_row, "Send", self.send)
        self.send_btn.pack(side="left", padx=(6, 0))
        panes = tk.Frame(self.body)
        panes.pack(side="top", fill="both", expand=True, padx=6)
        self.panes = panes
        self.listbox = tk.Listbox(panes, width=24, relief="flat", highlightthickness=1, exportselection=False, activestyle="none")
        self.listbox.pack(side="left", fill="y")
        self.listbox.bind("<<ListboxSelect>>", self._picked)
        self.view = tk.Text(panes, wrap="word", relief="flat", highlightthickness=1, state="disabled", padx=8, pady=6)
        self.view.pack(side="left", fill="both", expand=True, padx=(6, 0))
        self.apply_theme()
        if self.user is None or self.user == "root" or self.user not in app.term.users:
            self._say("Messages are for accounts (root has none).")
            self.entry.configure(state="disabled")
            return
        try:
            self._store = core._load_chat_layer().ChatStore(app.term)
        except ImportError as e:
            self._say("The messenger is not available: %s" % e)
            self.entry.configure(state="disabled")
            return
        cfg = app.term.config
        self.info.configure(text="This host: %s   other hosts: %s" % (app.term.host_name(), "on" if cfg["chat_federation"] else "off"))
        self.entry.focus_set()
        self.refresh(force=True)
        self._poll_job = self.after(self.POLL_MS, self._poll)

    # ---- chrome
    def apply_content_theme(self):
        if not hasattr(self, "view"):
            return
        c = CHROME[self.app.theme]
        for w in (self.body, self.bar_frame, self.entry_row, self.panes):
            w.configure(bg=c["panel"])
        for w in list(self.bar_frame.winfo_children()) + list(self.entry_row.winfo_children()):
            if getattr(w, "_tool", False):
                w.configure(bg=c["btn"], fg=c["btn_fg"])
        self.info.configure(bg=c["panel"], fg=c["sub_fg"])
        self.status.configure(bg=c["panel"], fg=c["sub_fg"])
        self.entry.configure(bg=c["field"], fg=c["panel_fg"], insertbackground=c["panel_fg"], highlightbackground=c["border"], highlightcolor=c["accent"])
        self.listbox.configure(bg=c["field"], fg=c["panel_fg"], selectbackground=c["accent"], selectforeground=c["accent_fg"], highlightbackground=c["border"])
        self.view.configure(bg=c["field"], fg=c["panel_fg"], highlightbackground=c["border"], font=("Helvetica", 12))
        self.view.tag_configure("me", foreground=c["accent"], font=("Helvetica", 12, "bold"))
        self.view.tag_configure("them", foreground=c["panel_fg"], font=("Helvetica", 12, "bold"))
        self.view.tag_configure("dim", foreground=c["sub_fg"])
        self.view.tag_configure("bad", foreground=c["error"])

    def _say(self, text):
        self.view.configure(state="normal")
        self.view.delete("1.0", "end")
        self.view.insert("end", text, "dim")
        self.view.configure(state="disabled")

    # ---- reading (helper thread)
    def _path(self):
        return os.path.join(self.app.term.home_root, ".chat", self.user + ".jsonl")

    def _poll(self):
        self._poll_job = None
        if not self.winfo_exists():
            return
        try:
            stamp = os.stat(self._path()).st_mtime_ns
        except OSError:
            stamp = None
        if stamp != self._stamp:
            self.refresh()
        self._poll_job = self.after(self.POLL_MS, self._poll)

    def refresh(self, force=False):
        if self._store is None or (self._busy and not force):
            return
        self._busy = True
        peer, store, user = self.peer, self._store, self.user
        try:
            stamp = os.stat(self._path()).st_mtime_ns
        except OSError:
            stamp = None

        def work():
            if peer:
                store.mark_read(user, peer)
            return store.conversations(user), (store.thread(user, peer, 200) if peer else []), store.blocked(user)

        def done(result):
            self._busy = False
            if result is None or not self.winfo_exists():
                return
            self._stamp = stamp
            self.convs, thread, blocked = result
            self._fill(thread, blocked)
        self.app._bg(work, done)

    def _fill(self, thread, blocked):
        unread = sum(c["unread"] for c in self.convs if c["peer"] != self.peer)
        self.set_title("Messages" + (" (%d)" % unread if unread else ""))
        self.listbox.delete(0, "end")
        names = [c["peer"] for c in self.convs]
        if self.peer and self.peer not in names:
            names.insert(0, self.peer)
        by_peer = {c["peer"]: c for c in self.convs}
        for name in names:
            n = by_peer.get(name, {}).get("unread", 0) if name != self.peer else 0
            self.listbox.insert("end", name + ("  (%d)" % n if n else ""))
        self._names = names
        if self.peer in names:
            self.listbox.selection_set(names.index(self.peer))
        self.view.configure(state="normal")
        self.view.delete("1.0", "end")
        if not self.peer:
            self.view.insert("end", "Pick a conversation, or press New.\n\nTo reach a user of another host write user@host.", "dim")
        else:
            if self.peer.lower() in {b.lower() for b in blocked}:
                self.view.insert("end", "(you blocked %s)\n\n" % self.peer, "bad")
            if not thread:
                self.view.insert("end", "No messages yet.", "dim")
            for m in thread:
                mine = m["dir"] == "out"
                stamp = time.strftime("%H:%M", time.localtime(m["t"] / 1e9))
                self.view.insert("end", "%s  %s\n" % ("You" if mine else self.peer, stamp), "me" if mine else "them")
                self.view.insert("end", m["text"] + "\n")
                if isinstance(m.get("file"), dict):
                    self.view.insert("end", "[file %s, %d kB]%s\n" % (str(m["file"].get("name", "file"))[:60], (int(m["file"].get("size", 0)) + 1023) // 1024,
                                                                     "  - press Save file" if not mine else ""), "dim")
                if m.get("st") == "queued":
                    self.view.insert("end", "waiting to be delivered\n", "dim")
                elif m.get("st") == "failed":
                    self.view.insert("end", "NOT delivered: %s\n" % m.get("why", ""), "bad")
                self.view.insert("end", "\n")
            self.view.see("end")
        self.view.configure(state="disabled")

    # ---- actions
    def _picked(self, _e=None):
        sel = self.listbox.curselection()
        names = getattr(self, "_names", [])
        if sel and sel[0] < len(names):
            self.peer = names[sel[0]]
            self.status.configure(text="")
            self.refresh(force=True)
            self.entry.focus_set()

    def new_message(self):
        text = self.app.ask_string("New message", "To (user, or user@host):")
        if not text:
            return
        parsed = core._load_chat_layer().parse_address(text)
        if parsed is None:
            self.status.configure(text="That is not an address (user, or user@host).")
            return
        user, host = parsed
        local = host is None or self.app.term.is_own_host(host)
        target = self._store.canon(user) if local else user
        if local and target is None:
            self.status.configure(text="No user '%s' on this host." % user)
            return
        self.peer = self._store.label(target, host)
        self.status.configure(text="")
        self.refresh(force=True)
        self.entry.focus_set()

    def send(self):
        text = self.entry.get()
        if self._store is None or not text.strip():
            return
        if not self.peer:
            self.status.configure(text="Pick a conversation first (or press New).")
            return
        store, user, peer = self._store, self.user, self.peer
        need = store.plain_check(user, peer)
        if need:
            warning = store.plain_warning(user, need)
            button, _ = self.app.dialog("Unsafe host: " + need, warning, buttons=("Cancel", "Approve"),
                                        delay=int(self.app.term.config["chat_plain_wait"]) + 1)
            if button != "Approve":
                return
            ok, why = store.plain_approve(user, need)
            if not ok:
                self.status.configure(text=why)
                return
        self.entry.delete(0, "end")

        def done(result):
            if not self.winfo_exists():
                return
            ok, message = result if result else (False, "could not send")
            self.status.configure(text="" if ok else message)
            self.refresh(force=True)
        self.app._bg(lambda: store.send(user, peer, text), done)

    def attach_file(self):
        """Send a file from your own folder (or Shared): the person at the keyboard picks it by name."""
        if self._store is None or not self.peer:
            self.status.configure(text="Pick a conversation first (or press New).")
            return
        rel = self.app.ask_string("Attach file", "File name (in your home folder, or ~shared/name):")
        if not rel or not rel.strip():
            return
        term = self.app.term
        raw = rel.strip()
        path = os.path.abspath(os.path.join(term.nas_root(), raw[8:]) if raw.startswith("~shared/") else os.path.join(term._user_home(self.user), raw))
        if not term.file_access_ok(path) or not os.path.isfile(path) or os.path.islink(path):
            self.status.configure(text="No such file.")
            return
        store, user, peer, note = self._store, self.user, self.peer, self.entry.get()
        need = store.plain_check(user, peer)
        if need:
            self.status.configure(text="Send a text message to that host first (it needs your approval).")
            return
        try:
            with open(path, "rb") as f:
                data = f.read(store.file_cap() + 1)
        except OSError as e:
            self.status.configure(text=e.strerror or "cannot read that file")
            return
        self.entry.delete(0, "end")

        def done(result):
            if not self.winfo_exists():
                return
            ok, message = result if result else (False, "could not send")
            self.status.configure(text="File sent." if ok else message)
            self.refresh(force=True)
        self.app._bg(lambda: store.send(user, peer, note, attach=(os.path.basename(path), data)), done)

    def save_file(self):
        """Save the newest file received in this conversation into <home>/received/ (it is only saved, never opened)."""
        if self._store is None or not self.peer:
            return
        mine = [m for m in self._store.thread(self.user, self.peer, 100) if m["dir"] == "in" and isinstance(m.get("file"), dict)]
        if not mine:
            self.status.configure(text="No received file in this conversation.")
            return
        ok, text = self._store.save_file(self.user, mine[-1]["id"], self.app.term._user_home(self.user))
        self.status.configure(text=("Saved as ~/" + text) if ok else text)

    def _block(self, on):
        if self._store is None or not self.peer:
            return
        ok, label = self._store.set_block(self.user, self.peer, on)
        self.status.configure(text=("%s %s." % ("Blocked" if on else "Unblocked", label)) if ok else label)
        self.refresh(force=True)

    def delete_chat(self):
        if self._store is None or not self.peer:
            return
        if self.app.confirm("Delete conversation", "Remove the conversation with %s from your messages? (The other person keeps theirs.)" % self.peer, "Delete"):
            self._store.clear(self.user, self.peer)
            self.peer = None
            self.refresh(force=True)

    def destroy_window(self):
        if self._poll_job is not None:
            try:
                self.after_cancel(self._poll_job)
            except tk.TclError:
                pass
            self._poll_job = None
        super().destroy_window()


class ListPanel(Window):
    """A small window with a list and buttons (Search, Notifications, the Trash of Shared, earlier versions of a file).
    Plain text only; every action goes through Terminal methods that do their own checks."""
    app_name = "List"

    def __init__(self, app, title, w=560, h=360, header="", actions=(), entry=None):
        super().__init__(app, title, w, h, 200, 120)
        self.payloads = []
        self.header = tk.Label(self.body, text=header, anchor="w", justify="left", padx=8, wraplength=w - 30)
        self.header.pack(side="top", fill="x", pady=(6, 0))
        self.bar_frame = tk.Frame(self.body)
        self.bar_frame.pack(side="top", fill="x", padx=6, pady=6)
        self.entry = None
        if entry:
            self.entry = tk.Entry(self.bar_frame, relief="flat")
            self.entry.pack(side="left", fill="x", expand=True, padx=(0, 6), ipady=3)
            self.entry.bind("<Return>", lambda e: entry())
            tool_button(self.bar_frame, "Search", entry).pack(side="left", padx=(0, 4))
        for label, fn in actions:
            tool_button(self.bar_frame, label, fn).pack(side="left", padx=(0, 4))
        frame = tk.Frame(self.body)
        frame.pack(side="top", fill="both", expand=True, padx=6, pady=(0, 6))
        sb = tk.Scrollbar(frame)
        sb.pack(side="right", fill="y")
        self.listbox = tk.Listbox(frame, font=app.mono, activestyle="none", borderwidth=0, highlightthickness=0,
                                  exportselection=False, yscrollcommand=sb.set, width=10, height=4)
        self.listbox.pack(side="left", fill="both", expand=True)
        sb.config(command=self.listbox.yview)
        self.listbox.bind("<Double-Button-1>", lambda e: self.activate_row())
        self.apply_theme()

    def apply_content_theme(self):
        if not hasattr(self, "listbox"):
            return
        t, c = TERM_THEMES[self.app.theme], CHROME[self.app.theme]
        self.body.configure(bg=c["panel"])
        self.bar_frame.configure(bg=c["panel"])
        self.header.configure(bg=c["panel"], fg=c["btn_fg"])
        self.listbox.configure(bg=t["bg"], fg=t["fg"], selectbackground=t["select"], selectforeground=t["fg"])
        if self.entry is not None:
            self.entry.configure(bg=t["bg"], fg=t["fg"], insertbackground=t["cursor"])
        for w in self.bar_frame.winfo_children():
            if getattr(w, "_tool", False):
                w.configure(bg=c["btn"], fg=c["btn_fg"])

    def fill(self, rows, empty="Nothing here."):
        self.listbox.delete(0, "end")
        self.payloads = []
        for text, payload in rows:
            self.listbox.insert("end", "".join(ch if ch.isprintable() else " " for ch in str(text))[:300])
            self.payloads.append(payload)
        if not rows:
            self.listbox.insert("end", empty)

    def current(self):
        sel = self.listbox.curselection()
        if not sel or sel[0] >= len(self.payloads):
            return None
        return self.payloads[sel[0]]

    def activate_row(self):
        pass


class SearchWindow(ListPanel):
    app_name = "Search"

    def __init__(self, app):
        super().__init__(app, "Search", 600, 380, "Searches the names and text of your files and of Shared.", entry=lambda: self.go())
        self.entry.focus_set()

    def go(self):
        query = self.entry.get().strip()
        if len(query) < 2:
            self.header.configure(text="Type at least 2 letters.")
            return
        hits = self.app.term.search_files(query)
        rows = []
        for h in hits:
            where = ("Shared/" if h["disk"] == "shared" else "~/") + h["path"] + ("/" if h["dir"] else "")
            rows.append((where + (":%d  %s" % (h["line"], h["text"]) if h["kind"] == "text" else ""), h))
        self.fill(rows, "Nothing found.")

    def activate_row(self):
        h = self.current()
        if not h:
            return
        root = self.app.term.disk_root(h["disk"])
        if root is None:
            return
        path = os.path.join(root, h["path"])
        if not self.app.term.disk_allows(h["disk"], path):
            return
        if h["dir"]:
            self.app.launch("Files")
            files = [w for w in self.app.windows if isinstance(w, FilesWindow)]
            if files:
                files[-1].disk, files[-1].hist, files[-1].path = h["disk"], [], path
                files[-1].refresh()
        else:
            self.app.open_in_textedit(path)


class NotificationsWindow(ListPanel):
    app_name = "Notifications"

    def __init__(self, app):
        super().__init__(app, "Notifications", 520, 340, "Chat, updates and notes you saved with `notify add`.",
                         actions=(("Clear notes", self.clear_notes), ("Refresh", self.load)))
        self.load()

    def load(self):
        rows = []
        for i in self.app.term.notifications()[:30]:
            when = time.strftime("%m-%d %H:%M", time.localtime(i["at"])) if i.get("at") else "now"
            rows.append(("%s  [%s] %s" % (when, i.get("src", "?"), i["text"]), i))
        self.fill(rows, "No notifications.")

    def clear_notes(self):
        try:
            os.remove(self.app.term._notify_path())
        except OSError:
            pass
        self.load()


class TrashWindow(ListPanel):
    app_name = "Trash"

    def __init__(self, app, on_change=None):
        super().__init__(app, "Trash of Shared", 560, 340, "Files deleted from Shared wait here. Restore never overwrites a file that exists.",
                         actions=(("Restore", self.restore),))
        self.on_change = on_change
        self.load()

    def load(self):
        self.app.term.trash_cleanup()
        rows = []
        for item, meta in self.app.term.trash_items()[:200]:
            rows.append(("%s%s   %s by %s" % (meta["rel"], "/" if meta.get("dir") else "", time.strftime("%Y-%m-%d %H:%M", time.localtime(meta.get("at", 0))), meta.get("by", "?")), item))
        self.fill(rows, "The Trash is empty.")

    def restore(self):
        item = self.current()
        if not item:
            return
        ok, msg = self.app.term.trash_restore(item)
        self.app.alert("Trash", ("Restored to Shared/" + msg) if ok else msg)
        self.load()
        if self.on_change:
            self.on_change()


class VersionsWindow(ListPanel):
    app_name = "Versions"

    def __init__(self, app, path, on_change=None):
        super().__init__(app, "Earlier versions", 520, 300, path, actions=(("Restore", self.restore),))
        self.path, self.on_change = path, on_change
        rows = [("%s  by %s  %d bytes" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)), who, size), name)
                for name, t, who, size in app.term.nas_versions(path)]
        self.fill(rows, "No earlier versions of this file.")

    def restore(self):
        name = self.current()
        if not name:
            return
        err = self.app.term.nas_restore_version(self.path, name)
        self.app.alert("Versions", err or "Restored.")
        if self.on_change:
            self.on_change()


class HelpWindow(Window):
    """Help: search and read the user guide (How to Use TerminalOS.txt). Plain text, nothing is executed."""
    app_name = "Help"

    def __init__(self, app):
        super().__init__(app, "Help", 760, 480, 170, 90)
        self.heads = []
        bar = tk.Frame(self.body)
        bar.pack(side="top", fill="x", padx=6, pady=6)
        self.bar_frame = bar
        self.entry = tk.Entry(bar, relief="flat")
        self.entry.pack(side="left", fill="x", expand=True, padx=(0, 6), ipady=3)
        self.entry.bind("<Return>", lambda e: self.search())
        tool_button(bar, "Search", self.search).pack(side="left", padx=(0, 4))
        tool_button(bar, "Chapters", self.show_chapters).pack(side="left", padx=(0, 4))
        tool_button(bar, "Lessons", self.show_lessons).pack(side="left")
        frame = tk.Frame(self.body)
        frame.pack(side="top", fill="both", expand=True)
        sb = tk.Scrollbar(frame)
        sb.pack(side="right", fill="y")
        self.text = tk.Text(frame, wrap="word", borderwidth=0, padx=12, pady=10, yscrollcommand=sb.set, height=4, width=20, cursor="arrow", font=app.mono)
        self.text.pack(side="left", fill="both", expand=True)
        sb.config(command=self.text.yview)
        self.text.tag_configure("h", font=(app.mono.actual("family"), app.mono.actual("size") + 1, "bold"), spacing1=10, spacing3=4)
        self.text.tag_configure("link", underline=True)
        self.apply_theme()
        self.show_chapters()

    def apply_content_theme(self):
        if not hasattr(self, "text"):
            return
        t, c = TERM_THEMES[self.app.theme], CHROME[self.app.theme]
        self.body.configure(bg=c["panel"])
        self.bar_frame.configure(bg=c["panel"])
        self.entry.configure(bg=t["bg"], fg=t["fg"], insertbackground=t["cursor"])
        self.text.configure(bg=t["bg"], fg=t["fg"], selectbackground=t["select"])
        for w in self.bar_frame.winfo_children():
            if getattr(w, "_tool", False):
                w.configure(bg=c["btn"], fg=c["btn_fg"])

    def _put(self, blocks):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        for kind, value in blocks:
            if kind == "h":
                self.text.insert("end", value + "\n", "h")
            else:
                self.text.insert("end", value + "\n\n")
        self.text.configure(state="disabled")
        self.text.yview_moveto(0)

    def show_lessons(self):
        term = self.app.term
        state = term._lesson_state() if term.current_user and not term._is_root() else {}
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", "Lessons (click Start, then do the steps in the Terminal; they tick by themselves)\n\n", "h")
        for lid in term.lesson_files():
            les = term.load_lesson(lid)
            if not les:
                continue
            done, total = term.lesson_progress(lid)
            self.text.insert("end", "%s  (%d/%d)\n" % (les["title"], done, total), "h")
            self.text.insert("end", les["about"] + "\n")
            for i, step in enumerate(les["steps"]):
                self.text.insert("end", "  [%s] %d. %s\n" % ("x" if i < done else " ", i + 1, step["text"]))
            tag = "les_" + re.sub(r"[^A-Za-z0-9]", "_", lid)
            label = "Check my progress" if state.get("current") == lid else "Start this lesson"
            self.text.insert("end", label + "\n\n", ("link", tag))
            self.text.tag_bind(tag, "<Button-1>", lambda e, l=lid: self._lesson_go(l))
            self.text.tag_bind(tag, "<Enter>", lambda e: self.text.configure(cursor="hand2"))
            self.text.tag_bind(tag, "<Leave>", lambda e: self.text.configure(cursor="arrow"))
        self.text.configure(state="disabled")
        self.text.yview_moveto(0)

    def _lesson_go(self, lid):
        term = self.app.term
        if term.current_user is None or term._is_root():
            return
        state = term._lesson_state()
        state["current"] = lid
        term._lesson_save(state)
        self.show_lessons()

    def show_chapters(self):
        self.heads = core.docs_headings()
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", "Chapters (click one), or search above.\n\n", "h")
        for i, head in enumerate(self.heads):
            tag = "chap%d" % i
            self.text.insert("end", head + "\n", ("link", tag))
            self.text.tag_bind(tag, "<Button-1>", lambda e, h=head: self.open_chapter(h))
            self.text.tag_bind(tag, "<Enter>", lambda e: self.text.configure(cursor="hand2"))
            self.text.tag_bind(tag, "<Leave>", lambda e: self.text.configure(cursor="arrow"))
        self.text.configure(state="disabled")

    def open_chapter(self, head):
        blocks = [("h", head)] + [("p", t) for h, t in core.docs_sections() if h == head]
        self._put(blocks)

    def search(self):
        q = self.entry.get().strip()
        if not q:
            return
        hits = core.docs_search(q, 12)
        if not hits:
            self._put([("h", "Nothing found for \"%s\"." % q[:40])])
            return
        blocks = []
        for h, t in hits:
            blocks += [("h", h), ("p", t[:3000])]
        self._put(blocks)


class MarketplaceWindow(Window):
    """Marketplace: the plugin library on GitHub (market.py). Official plugins carry a star and the word Official and run
    inside TerminalOS; the rest run in the plugin sandbox. The list is fetched on a helper thread; installing asks first."""
    app_name = "Marketplace"

    def __init__(self, app):
        super().__init__(app, "Marketplace", 780, 520, 160, 80)
        self.rows = []
        self.index = {}
        self._busy = False
        bar = tk.Frame(self.body)
        bar.pack(side="top", fill="x", padx=6, pady=6)
        self.bar_frame = bar
        self.btn_refresh = tool_button(bar, "Refresh", self.refresh)
        self.btn_install = tool_button(bar, "Install", self.install_selected)
        self.btn_update = tool_button(bar, "Update all", self.update_all)
        self.btn_load = tool_button(bar, "Load", self.load_selected)
        self.btn_remove = tool_button(bar, "Remove", self.remove_selected)
        for b in (self.btn_refresh, self.btn_install, self.btn_update, self.btn_load, self.btn_remove):
            b.pack(side="left", padx=(0, 4))
        self.status = tk.Label(self.body, text="", anchor="w", padx=8)
        self.status.pack(side="bottom", fill="x", pady=(0, 4))
        panes = tk.Frame(self.body)
        panes.pack(side="top", fill="both", expand=True, padx=6)
        self.panes = panes
        self.listbox = tk.Listbox(panes, width=30, relief="flat", highlightthickness=1, exportselection=False, activestyle="none")
        self.listbox.pack(side="left", fill="y")
        self.listbox.bind("<<ListboxSelect>>", self._picked)
        self.view = tk.Text(panes, wrap="word", relief="flat", highlightthickness=1, state="disabled", padx=8, pady=6)
        self.view.pack(side="left", fill="both", expand=True, padx=(6, 0))
        self.apply_theme()
        if app.term.remote or app.desktop_user is None:
            self._say("Log in to use the Marketplace.")
            return
        self.refresh()

    def apply_content_theme(self):
        if not hasattr(self, "view"):
            return
        c = CHROME[self.app.theme]
        for w in (self.body, self.bar_frame, self.panes):
            w.configure(bg=c["panel"])
        for w in self.bar_frame.winfo_children():
            if getattr(w, "_tool", False):
                w.configure(bg=c["btn"], fg=c["btn_fg"])
        self.status.configure(bg=c["panel"], fg=c["sub_fg"])
        self.listbox.configure(bg=c["field"], fg=c["panel_fg"], selectbackground=c["accent"], selectforeground=c["accent_fg"], highlightbackground=c["border"])
        self.view.configure(bg=c["field"], fg=c["panel_fg"], highlightbackground=c["border"], font=("Helvetica", 12))

    def _layer(self):
        return core._load_market_layer()

    def _say(self, text):
        self.view.configure(state="normal")
        self.view.delete("1.0", "end")
        self.view.insert("end", text)
        self.view.configure(state="disabled")

    def _selected(self):
        sel = self.listbox.curselection()
        return self.rows[sel[0]] if sel and sel[0] < len(self.rows) else None

    def _installed_files(self):
        try:
            home = self.app.term._user_home(self.app.desktop_user)
            return {v["name"]: f for f, v in self._layer().read_record(self.app.term, self.app.desktop_user).items()
                    if os.path.isfile(os.path.join(home, f))}
        except Exception:
            return {}

    def refresh(self):
        if self._busy:
            return
        self._busy = True
        self.status.configure(text="Contacting the plugin library ...")
        term = self.app.term

        def work():
            try:
                return ("ok", self._layer().load_index(term))
            except Exception as e:
                return ("err", str(e))

        def done(res):
            self._busy = False
            if not self.winfo_exists():
                return
            if not res or res[0] != "ok":
                self.status.configure(text="")
                self._say("Could not read the library: %s" % (res[1] if res else "error"))
                return
            self.index = res[1]
            self.rows = self._layer().order(self.index)
            have = self._installed_files()
            self.listbox.delete(0, "end")
            for e in self.rows:
                self.listbox.insert("end", ("★ " if e["official"] else "  ") + e["name"] + ("  ✓" if e["name"] in have else ""))
            self.status.configure(text="%d plugin(s).  ★ = Official   ✓ = installed" % len(self.rows))
            self._say("Pick a plugin on the left." if self.rows else "The library is empty.")

        self.app._bg(work, done)

    def _picked(self, _e=None):
        e = self._selected()
        if e:
            have = e["name"] in self._installed_files()
            self._say("\n".join(self._layer().describe(e)) + ("\n\nInstalled." if have else ""))

    def _install(self, entries, verb):
        if self._busy or not entries:
            return
        text = "\n\n".join("\n".join(self._layer().describe(e)) for e in entries)
        if not self.app.confirm(verb + " from the library", text, verb):
            return
        self._busy = True
        self.status.configure(text="Downloading ...")
        term, layer = self.app.term, self._layer()

        def work():
            out = []
            for e in entries:
                try:
                    f, _ = layer.install(term, e["name"], lambda lines: True)
                    out.append("%s saved as %s" % (e["name"], f))
                except Exception as ex:
                    out.append("%s: %s" % (e["name"], ex))
            return out

        def done(out):
            self._busy = False
            if not self.winfo_exists():
                return
            self.status.configure(text="")
            self.app.alert(verb, "\n".join(out or ["error"]) + "\n\nPress Load to start it.")
            self.refresh()

        self.app._bg(work, done)

    def install_selected(self):
        e = self._selected()
        if e:
            self._install([e], "Install")

    def update_all(self):
        try:
            todo = self._layer().updates(self.app.term, self.index)
        except Exception:
            todo = []
        if todo:
            self._install(todo, "Update")
        else:
            self.app.alert("Update", "Everything you installed is up to date.")

    def load_selected(self):
        e = self._selected()
        f = self._installed_files().get(e["name"]) if e else None
        if not f:
            self.app.alert("Load", "Install the plugin first.")
            return
        if not self.app.confirm("Load " + f, "Run  pm flash %s  in the Terminal now?" % f, "Load"):
            return
        self.app.term_win.show()
        if not self.app.term_win.view.inject("pm flash " + f):
            self.app.alert("Load", "The Terminal is busy. Type:  pm flash %s" % f)

    def remove_selected(self):
        e = self._selected()
        if not e or e["name"] not in self._installed_files():
            self.app.alert("Remove", "You did not install that plugin from the library.")
            return
        if not self.app.confirm("Remove " + e["name"], "Delete the plugin file you installed from the library?", "Remove"):
            return
        try:
            self._layer().remove(self.app.term, e["name"])
        except Exception as ex:
            self.app.alert("Remove", str(ex))
        self.refresh()


class SettingsWindow(Window):
    """Settings: appearance for everyone; accounts and root for administrators."""
    app_name = "Settings"
    TABS = ("Appearance", "Commands", "Accounts", "Security", "Hosting", "Config")

    def __init__(self, app):
        super().__init__(app, "Settings", 700, 610, 210, 60)
        self.tab = "Appearance"
        self._snapshot = None
        self._users = []
        self.tabbar = tk.Frame(self.body)
        self.tabbar.pack(side="top", fill="x", padx=12, pady=(10, 4))
        self.tab_labels = {}
        for name in self.TABS:
            lab = tk.Label(self.tabbar, text=name, padx=16, pady=6, cursor="hand2")
            lab.pack(side="left", padx=(0, 6))
            lab.bind("<Button-1>", lambda e, n=name: self.show_tab(n))
            self.tab_labels[name] = lab
        self.content = tk.Frame(self.body)
        self.content.pack(side="top", fill="both", expand=True, padx=16, pady=8)
        self.apply_theme()
        self.show_tab("Appearance")

    def apply_content_theme(self):
        if hasattr(self, "content"):
            self.show_tab(self.tab)

    # ---- small builders
    def _label(self, text, bold=False, dim=False, size=13, pady=(0, 6)):
        c = CHROME[self.app.theme]
        lab = tk.Label(self.content, text=text, anchor="w", justify="left", wraplength=580,
                       bg=c["panel"], fg=c["sub_fg"] if dim else c["panel_fg"],
                       font=("Helvetica", size, "bold" if bold else "normal"))
        lab.pack(anchor="w", pady=pady)
        return lab

    def _btn(self, parent, text, command, enabled=True, primary=False):
        c = CHROME[self.app.theme]
        lab = tk.Label(parent, text=text, padx=12, pady=5, cursor="hand2" if enabled else "arrow",
                       bg=c["accent"] if primary and enabled else c["btn"],
                       fg=(c["accent_fg"] if primary else c["btn_fg"]) if enabled else c["title_dim"],
                       font=("Helvetica", 12))
        lab.enabled = enabled
        if enabled:
            lab.bind("<Button-1>", lambda e: command())
        return lab

    def _row(self):
        c = CHROME[self.app.theme]
        row = tk.Frame(self.content, bg=c["panel"])
        row.pack(anchor="w", pady=(0, 8))
        return row

    # ---- tabs
    def show_tab(self, name):
        c = CHROME[self.app.theme]
        self.tab = name
        for child in self.content.winfo_children():
            child.destroy()
        self.tabbar.configure(bg=c["panel"])
        self.content.configure(bg=c["panel"])
        self.body.configure(bg=c["panel"])
        for n, lab in self.tab_labels.items():
            lab.configure(bg=c["accent"] if n == name else c["btn"],
                          fg=c["accent_fg"] if n == name else c["btn_fg"], font=("Helvetica", 12))
        {"Appearance": self._tab_appearance, "Commands": self._tab_commands, "Accounts": self._tab_accounts,
         "Security": self._tab_security, "Hosting": self._tab_hosting, "Config": self._tab_config}[name]()
        self._snapshot = self._take_snapshot()

    def _take_snapshot(self):
        t = self.app.term
        return (t.current_user, tuple(t.admins), tuple(sorted(t.users)), t.root_password_is_custom(),
                tuple(t.boot_status()[0]), tuple(t.boot_alerts), t.config_trusted,
                tuple((r["source"], r["name"], r["enabled"]) for r in t.plugin_command_table()),
                self._hosting_signature())

    def sync(self):
        """Called every second: rebuild the page if the user, admins or root password changed."""
        if self.winfo_exists() and self._take_snapshot() != self._snapshot:
            self.show_tab(self.tab)

    # ---- Hosting: let other people use this TerminalOS over the network (administrators)
    def _host_layer(self):
        try:
            return core._load_host_layer()
        except ImportError:
            return None

    def _hosting_signature(self):
        layer = self._host_layer() if self.tab == "Hosting" else None
        if layer is None:
            return None
        t = self.app.term
        return (tuple(layer.sessions_of(t)), tuple(sorted(t.approved_host_plugins())), layer.server_of(t) is not None
                and layer.server_of(t).listener is not None)

    def _tab_hosting(self):
        app, t, c = self.app, self.app.term, CHROME[self.app.theme]
        layer = self._host_layer()
        can = t.can_administer()
        self._label("Shared hosting", bold=True, size=16)
        if layer is None:
            self._label("host.py was not found next to main.py, so hosting is not available.", dim=True)
            return
        if not can:
            self._label("Only administrators can let other people connect to this TerminalOS.", dim=True)
            return
        server = layer.server_of(t)
        running = server is not None and server.listener is not None
        other = None if running else layer.external_host(t)          # e.g. the system service (another process)
        if other is not None:
            self._label("Running in another process (pid %s, for example the system service) on port %s%s. Stop or restart it "
                        "where it runs (systemd: sudo systemctl restart terminalos)." % (
                            other["pid"], other.get("port"), ", browser desktop on port %s" % other["web_port"] if other.get("web_port") else ""), size=12)
            for s in (other.get("sessions") or []):
                self._label("#%s  %-14s %s" % (s.get("id", "?"), s.get("user") or "(logging in)", s.get("addr", "?")), dim=True, size=11)
        elif running:
            self._label("Running on %s:%d since %s. People connect with:  nc %s %d  (or telnet)." % (
                server.bound[0], server.bound[1], time.strftime("%H:%M", time.localtime(server.started)),
                "127.0.0.1" if server.bound[0] == "127.0.0.1" else "<this computer's address>", server.bound[1]), size=12)
            if server.web_bound:
                self._label("Browser desktop: %s://%s:%d/" % ("https" if server.tls else "http", "127.0.0.1" if server.web_bound[0] == "127.0.0.1"
                                                              else "<this computer's address>", server.web_bound[1]), size=12)
        else:
            self._label("Not running. People on this computer (or through an SSH tunnel) can connect while it is on. "
                        "Each visitor gets their own isolated session: no Python, no root, no admin commands.", dim=True, size=12)
        row = self._row()
        self._btn(row, "Start (this computer only)", self.act_host_start, enabled=not running and other is None, primary=True).pack(side="left", padx=(0, 8))
        self._btn(row, "Stop", self.act_host_stop, enabled=running).pack(side="left", padx=(0, 8))
        self._btn(row, "Dashboard", lambda: app.alert("Host dashboard", "\n".join(layer.dashboard_lines(t, server)))).pack(side="left")
        self._label("Limits (change them in the Config tab): %d people, %d per address, idle %d min. Network listening is %s." % (
            t.config["host_max_sessions"], t.config["host_per_ip"], t.config["host_idle_minutes"],
            "allowed (host start --lan in the Terminal)" if t.config["host_lan"] else "off"), dim=True, size=11)
        self._label("Connected", bold=True, pady=(10, 4))
        sessions = layer.sessions_of(t)
        if not sessions:
            self._label("Nobody is connected.", dim=True, size=12)
        for sid, user, ip, idle in sessions:
            line = tk.Frame(self.content, bg=c["panel"])
            line.pack(anchor="w", pady=1)
            tk.Label(line, text="#%d  %-14s %-18s idle %ds" % (sid, user or "(logging in)", ip, idle), bg=c["panel"],
                     fg=c["panel_fg"], font=app.mono).pack(side="left", padx=(0, 10))
            self._btn(line, "Kick", lambda sid=sid: self.act_host_kick(sid)).pack(side="left")
        self._label("Plugins visitors may load", bold=True, pady=(12, 4))
        approved = t.approved_host_plugins()
        if not approved:
            self._label("None. Visitors can only use the built-in commands.", dim=True, size=12)
        for name, e in sorted(approved.items()):
            line = tk.Frame(self.content, bg=c["panel"])
            line.pack(anchor="w", pady=1)
            tk.Label(line, text=name + ("  (loads at login)" if e["autoload"] else ""), bg=c["panel"], fg=c["panel_fg"],
                     font=("Helvetica", 12)).pack(side="left", padx=(0, 10))
            self._btn(line, "Remove", lambda n=name: self.act_host_unapprove(n)).pack(side="left")
        row = self._row()
        self._btn(row, "Approve a plugin...", self.act_host_approve).pack(side="left")
        self._label("A plugin runs with full access to this computer, so approve only your own, reviewed plugins. "
                    "They are checked by file hash every time a visitor loads one.", dim=True, size=11)
        self._label("Messages between hosts", bold=True, pady=(12, 4))
        try:
            chat = core._load_chat_layer()
            peers = chat.load_peers(t)
        except ImportError:
            chat, peers = None, {}
        self._label("This host is named '%s'. Messages to other hosts are %s (chat_federation in the Config tab)." % (
            t.host_name(), "on" if t.config["chat_federation"] else "off"), dim=True, size=11)
        for name, e in sorted(peers.items()):
            line = tk.Frame(self.content, bg=c["panel"])
            line.pack(anchor="w", pady=1)
            tk.Label(line, text="%s   %s   %s" % (name, e["address"], "https" if e["tls"] else "http"), bg=c["panel"], fg=c["panel_fg"],
                     font=app.mono).pack(side="left", padx=(0, 10))
            self._btn(line, "Unpair", lambda n=name: self.act_peer_remove(n)).pack(side="left")
        if not peers:
            self._label("No paired hosts.", dim=True, size=12)
        row = self._row()
        self._btn(row, "Pair with a host...", self.act_peer_add, enabled=chat is not None).pack(side="left")
        self._label("Both administrators enter the same secret (leave it empty here to make one; it is shown once). "
                    "Each host's name must be the name the other one uses for it.", dim=True, size=11)

    def act_peer_add(self):
        t = self.app.term
        if not t.can_administer():
            return
        name = self.app.ask_string("Pair with a host", "The other host's name (its host_name):")
        if not name:
            return
        address = self.app.ask_string("Pair with a host", "Its address and browser port, e.g. 192.168.1.5:2380:")
        if not address:
            return
        secret = self.app.ask_string("Pair with a host", "Shared secret from the other administrator (empty = make a new one):")
        if secret is None or not self.app.reauth("Pair with a host"):
            return
        ok, value = core._load_chat_layer().add_peer(t, name.strip(), address.strip(), secret.strip() or None, False, "")
        if not ok:
            self.app.alert("Hosting", value)
        elif not secret.strip():
            self.app.alert("Paired", "The secret is below. Give it to the other host's administrator over a channel you trust; "
                                     "it is not shown again.\n\n%s\n\nOn the other host (its host_name must be '%s'): pair with %s using this secret."
                                     % (value, name.strip().lower(), t.host_name()))
        self.show_tab("Hosting")

    def act_peer_remove(self, name):
        t = self.app.term
        if t.can_administer() and self.app.reauth("Unpair " + name):
            core._load_chat_layer().remove_peer(t, name)
        self.show_tab("Hosting")

    def act_host_start(self):
        layer = self._host_layer()
        if layer is None or not self.app.term.can_administer() or not self.app.reauth("Start the host"):
            return
        ok, message = layer.start_server(self.app.term)
        if not ok:
            self.app.alert("Hosting", message)
        self.show_tab("Hosting")

    def act_host_stop(self):
        layer = self._host_layer()
        if layer is not None and self.app.term.can_administer():
            layer.stop_server(self.app.term)
        self.show_tab("Hosting")

    def act_host_kick(self, sid):
        layer = self._host_layer()
        if layer is not None and self.app.term.can_administer():
            layer.kick_session(self.app.term, sid)
        self.show_tab("Hosting")

    def act_host_approve(self):
        layer, t = self._host_layer(), self.app.term
        if layer is None or not t.can_administer():
            return
        name = self.app.ask_string("Approve a plugin", "File name of your plugin (in your home folder):")
        if not name or not self.app.reauth("Approve a plugin"):
            return
        autoload = self.app.confirm("Approve a plugin", "Load it automatically when somebody logs in remotely?", "Load at login")
        ok, message = layer.approve_plugin(t, name.strip(), autoload=autoload)
        if not ok:
            self.app.alert("Hosting", message)
        self.show_tab("Hosting")

    def act_host_unapprove(self, name):
        layer, t = self._host_layer(), self.app.term
        if layer is None or not t.can_administer():
            return
        registry = t.approved_host_plugins()
        registry.pop(name, None)
        layer._write_registry(t, registry)
        self.show_tab("Hosting")

    def _tab_commands(self):
        """Choose which commands (and apps) of the loaded plugins you want. Saved in your own folder."""
        app, c, term = self.app, CHROME[self.app.theme], self.app.term
        self._label("Plugin commands", bold=True, size=16)
        self._label("Switch off what you do not want to type or see. The choice is yours alone and is remembered "
                    "the next time the plugin is loaded.", dim=True, size=11, pady=(0, 6))
        rows = term.plugin_command_table()

        def sandbox_switch(now_on):
            if now_on:
                term.set_user_sandbox(True)
            else:
                # the same words and the same 5-second wait as `commands sandbox off`
                button, _ = app.dialog("Switch the plugin sandbox off?", term.SANDBOX_WARNING,
                                       buttons=("Cancel", "Switch off"), delay=5)
                if button != "Switch off" or not term.can_switch_sandbox_off():
                    return
                term.set_user_sandbox(False)
            self.show_tab("Commands")
        host_on = bool(term.config["plugin_sandbox"])
        box = tk.Frame(self.content, bg=c["panel"])
        box.pack(fill="x", anchor="w", pady=(0, 6))
        if not host_on:
            state, note = "OFF for everybody", "The host setting plugin_sandbox is false (Settings > Config)."
        elif term.plugin_sandbox_on():
            state, note = "ON", "Plugins no administrator approved run read-only: no writing, no programs, no network."
        else:
            state, note = "OFF for you", "Every plugin you load runs inside TerminalOS with your full rights."
        tk.Label(box, text="Plugin sandbox: " + state, bg=c["panel"], fg=c["panel_fg"], font=("Helvetica", 12, "bold")).pack(side="left", padx=(2, 10))
        if host_on:
            on_now = term.plugin_sandbox_on()
            self._btn(box, "Switch off\u2026" if on_now else "Switch on", lambda: sandbox_switch(not on_now)).pack(side="left", padx=(0, 10))
        tk.Label(box, text=note, bg=c["panel"], fg=c["sub_fg"], font=("Helvetica", 11), wraplength=380, justify="left").pack(side="left")
        holder = tk.Frame(self.content, bg=c["panel"])
        holder.pack(fill="both", expand=True)
        cv = tk.Canvas(holder, width=596, height=330, highlightthickness=0, bg=c["panel"])
        bar = tk.Scrollbar(holder, command=cv.yview)
        cv.configure(yscrollcommand=bar.set)
        cv.pack(side="left", fill="both", expand=True)
        bar.pack(side="left", fill="y")
        inner = tk.Frame(cv, bg=c["panel"])
        cv.create_window(0, 0, window=inner, anchor="nw")
        cv.bind("<MouseWheel>", lambda e: cv.yview_scroll(-1 if e.delta > 0 else 1, "units"))
        inner.bind("<MouseWheel>", lambda e: cv.yview_scroll(-1 if e.delta > 0 else 1, "units"))
        keep = getattr(self, "_cmd_scroll", 0.0)

        def refresh():
            self._cmd_scroll = cv.yview()[0]
            self.show_tab("Commands")

        def toggle_one(source, name, now):
            term.set_command_enabled(source, name, now)
            refresh()

        def toggle_all(source, now):
            term.set_plugin_enabled(source, now)
            refresh()

        if not rows:
            tk.Label(inner, text="No plugin commands are loaded in this session.\nLoad one with  pm flash <file>  in the "
                     "Terminal (pinned plugins load when you log in).", justify="left", anchor="w", wraplength=560,
                     bg=c["panel"], fg=c["sub_fg"], font=("Helvetica", 12)).pack(anchor="w", padx=4, pady=10)
        last = None
        for r in rows:
            if r["source"] != last:
                last = r["source"]
                head = tk.Frame(inner, bg=c["panel"])
                head.pack(fill="x", anchor="w", pady=(10, 2))
                tk.Label(head, text=last + ("  (sandboxed)" if r.get("trust") == "sandbox" else ""), bg=c["panel"], fg=c["panel_fg"],
                         font=("Helvetica", 13, "bold")).pack(side="left", padx=(2, 12))
                self._btn(head, "All on", lambda s=last: toggle_all(s, True)).pack(side="left", padx=(0, 6))
                self._btn(head, "All off", lambda s=last: toggle_all(s, False)).pack(side="left")
            line = tk.Frame(inner, bg=c["panel"])
            line.pack(fill="x", anchor="w")
            box = tk.Label(line, text="\u2611" if r["enabled"] else "\u2610", cursor="hand2", bg=c["panel"],
                           fg=c["accent"] if r["enabled"] else c["sub_fg"], font=("Helvetica", 16))
            box.pack(side="left", padx=(8, 6))
            box.bind("<Button-1>", lambda e, s=r["source"], n=r["name"], now=not r["enabled"]: toggle_one(s, n, now))
            label = r["name"] + ("  (app)" if r["kind"] == "app" else "")
            tk.Label(line, text=label, width=18, anchor="w", bg=c["panel"], fg=c["panel_fg"] if r["enabled"] else c["sub_fg"],
                     font=("Helvetica", 12, "bold")).pack(side="left")
            note = r["help"] if r["enabled"] or not r["help"] else r["help"]
            if r["enabled"] and r["kind"] == "command" and not r["active"]:
                note = "(a later plugin uses this name)  " + note
            tk.Label(line, text=note[:70], anchor="w", bg=c["panel"], fg=c["sub_fg"], font=("Helvetica", 11)).pack(side="left")
        inner.update_idletasks()
        cv.configure(scrollregion=(0, 0, 580, max(inner.winfo_reqheight(), 360)))
        cv.yview_moveto(keep)
        perms = term._load_plugin_perms()
        if perms:
            tk.Label(inner, text="Permissions you gave sandboxed plugins", bg=c["panel"], fg=c["panel_fg"], font=("Helvetica", 12, "bold"), anchor="w").pack(fill="x", padx=8, pady=(10, 2))
            for pname, e in sorted(perms.items()):
                line = tk.Frame(inner, bg=c["panel"])
                line.pack(fill="x", pady=1)
                tk.Label(line, text=pname, width=22, anchor="w", bg=c["panel"], fg=c["panel_fg"], font=("Helvetica", 12)).pack(side="left", padx=(8, 4))
                tk.Label(line, text=", ".join(e["granted"]) or "nothing allowed", anchor="w", bg=c["panel"], fg=c["sub_fg"], font=("Helvetica", 11)).pack(side="left")
                self._btn(line, "Revoke", lambda n=pname: (term.revoke_plugin_permissions(n), refresh())).pack(side="right", padx=8)
        foot = self._row()
        self._btn(foot, "Reset: everything on", lambda: (term.reset_command_prefs(), refresh())).pack(side="left", padx=(0, 8))
        self._btn(foot, "Refresh", refresh).pack(side="left")

    def _set_language(self, code):
        user = self.app.term.current_user
        ok, message = self.app.term.set_user_language(user, code) if user else (False, "no user")
        if not ok:
            self.app.alert("Language", message)
            return
        self.show_tab("Appearance")

    def _tab_appearance(self):
        app, c = self.app, CHROME[self.app.theme]
        self._label("Appearance", bold=True, size=16)
        row = self._row()
        self._btn(row, "Dark", lambda: app.set_theme("dark"), primary=app.theme == "dark").pack(side="left", padx=(0, 8))
        self._btn(row, "Light", lambda: app.set_theme("light"), primary=app.theme == "light").pack(side="left")
        self._label("Language", bold=True, pady=(8, 4))
        row = self._row()
        for code in core.LANGUAGES:
            self._btn(row, core.LANGUAGES[code], lambda code=code: self._set_language(code), primary=app.term.lang == code).pack(side="left", padx=(0, 8))
        self._label("Wallpaper", bold=True, pady=(8, 4))
        holder = tk.Frame(self.content, bg=c["panel"])
        holder.pack(anchor="w")
        cv = tk.Canvas(holder, width=596, height=210, highlightthickness=0, bg=c["panel"])
        bar = tk.Scrollbar(holder, command=cv.yview)
        cv.configure(yscrollcommand=bar.set)
        cv.pack(side="left")
        bar.pack(side="left", fill="y")
        cv.bind("<MouseWheel>", lambda e: cv.yview_scroll(-1 if e.delta > 0 else 1, "units"))
        self.wall_canvas = cv
        self.draw_wall_grid()
        row = self._row()
        self._btn(row, "Open Wallpapers Folder", lambda: app.open_wallpaper_folder()).pack(side="left", padx=(0, 8))
        if sys.platform == "darwin":
            self._btn(row, "Show in Finder", lambda: app.open_wallpaper_folder(in_finder=True)).pack(side="left", padx=(0, 8))
        self._btn(row, "Refresh", self.draw_wall_grid).pack(side="left")
        self._label("Your own pictures: copy .png .jpg .heic .webp ... into your wallpapers folder, then press Refresh.",
                    dim=True, size=11, pady=(0, 2))
        self._btn(self._row(), "Exit Full Screen" if app.fullscreen else "Enter Full Screen",
                  app.toggle_fullscreen).pack()

    def draw_wall_grid(self):
        cv = getattr(self, "wall_canvas", None)
        if cv is None or not cv.winfo_exists():
            return
        app, c = self.app, CHROME[self.app.theme]
        cv.delete("all")
        self._thumb_refs = []                                  # keep the PhotoImages alive
        cell_w, cell_h = THUMB_W + 12, THUMB_H + 12
        per_row = max(1, 590 // cell_w)
        y = 2
        cv.create_text(4, y + 8, text="Built-in", anchor="w", fill=c["sub_fg"], font=("Helvetica", 11, "bold"))
        y += 22
        current = None if app.wall_file else app.wall_idx % len(WALLPAPERS)
        half = THUMB_H // 2
        for i, (c1, c2) in enumerate(WALLPAPERS):
            x, top = 6 + (i % per_row) * cell_w, y + (i // per_row) * cell_h
            tag = "sw%d" % i
            cv.create_rectangle(x, top, x + THUMB_W, top + half, fill=c1, outline="", tags=tag)
            cv.create_rectangle(x, top + half, x + THUMB_W, top + THUMB_H, fill=c2, outline="", tags=tag)
            if i == current:
                cv.create_rectangle(x - 3, top - 3, x + THUMB_W + 3, top + THUMB_H + 3, outline=c["accent"],
                                    width=3, tags=tag)
            cv.tag_bind(tag, "<Button-1>", lambda e, i=i: app.set_wallpaper(i))
        y += ((len(WALLPAPERS) + per_row - 1) // per_row) * cell_h + 8
        cv.create_text(4, y + 8, text="Your pictures  (your wallpapers folder)", anchor="w", fill=c["sub_fg"],
                       font=("Helvetica", 11, "bold"))
        y += 22
        paths = app.wallpaper_paths()
        if not paths:
            cv.create_text(6, y + 4, anchor="nw", width=570, fill=c["sub_fg"], font=("Helvetica", 11),
                           text="No pictures yet. Use \"Open Wallpapers Folder\", add some, and press Refresh.")
            y += 40
        for k, name in enumerate(sorted(paths, key=str.lower)):
            x, top = 6 + (k % per_row) * cell_w, y + (k // per_row) * cell_h
            tag = "wf%d" % k
            thumb = app.thumbnail(paths[name])
            if thumb is not None:
                self._thumb_refs.append(thumb)
                cv.create_image(x, top, image=thumb, anchor="nw", tags=tag)
            else:
                cv.create_rectangle(x, top, x + THUMB_W, top + THUMB_H, fill=c["btn"], outline="", tags=tag)
                cv.create_text(x + THUMB_W // 2, top + THUMB_H // 2, text=name[:9], fill=c["btn_fg"],
                               font=("Helvetica", 9), tags=tag)
            if name == app.wall_file:
                cv.create_rectangle(x - 3, top - 3, x + THUMB_W + 3, top + THUMB_H + 3, outline=c["accent"],
                                    width=3, tags=tag)
            cv.tag_bind(tag, "<Button-1>", lambda e, n=name: app.set_wallpaper_file(n))
        if paths:
            y += ((len(paths) + per_row - 1) // per_row) * cell_h
        cv.configure(scrollregion=(0, 0, 590, y + 6))

    CONFIG_HINTS = {"login_max_failures": "1-50", "login_lock_seconds": "0-3600 seconds", "login_hide_users": "true or false", "max_plugin_apps": "1-16",
                    "default_theme": "dark or light", "language": "en or ru", "fullscreen": "true or false", "default_wallpaper": "0-99",
                    "wallpaper_max_mb": "1-200", "market": "true or false", "market_max_kb": "50-2000 KB", "update": "true or false",
                    "default_dock": "app names, comma separated (empty = only the Launcher)",
                    "host_port": "1024-65535", "host_max_sessions": "1-64", "host_per_ip": "1-16",
                    "host_idle_minutes": "1-1440", "host_lan": "true or false", "host_register": "true or false",
                    "host_web": "true or false", "host_web_port": "1024-65535", "chat_port": "0 or 1024-65535", "host_trust_proxy": "true or false", "host_require_tls": "true or false", "host_max_accounts": "1-10000", "host_max_accounts": "1-10000", "host_register_per_hour": "1-100",
                    "host_name": "letters, digits, - (empty = computer name)", "chat_hostname": "public domain or IP for open messaging (hidden elsewhere; empty = not set)", "host_login_seconds": "10-600", "host_ban_failures": "2-100",
                    "host_ban_seconds": "10-86400", "host_line_chars": "256-65536", "host_cpu_minutes": "1-1440",
                    "host_file_mb": "1-2048", "host_open_files": "32-4096", "web_text_kb": "1-2048", "web_upload_kb": "1-2048",
                    "web_picture_kb": "50-20000", "web_list_max": "50-5000", "web_photos_max": "10-2000",
                    "chat_max_chars": "50-20000", "chat_keep_kb": "16-8192", "chat_rate_per_minute": "1-600",
                    "nas_history": "0-50", "nas_trash_days": "0-3650 (0 = until emptied)", "nas_trash_mb": "1-1000000 MB", "search_files": "100-100000", "search_results": "5-500", "chat_file_kb": "0-512 kB (0 = no files in messages)", "chat_files_mb": "1-10000 MB",
                    "chat_federation": "true or false", "chat_open": "true or false", "chat_open_rate": "1-3000", "chat_open_rate_global": "5-30000", "host_expire_days": "0-3650 (0 = never)", "host_expire_keep": "true or false", "chat_plain": "true or false", "chat_plain_lan": "true or false", "chat_outbox_max": "1-1000", "chat_plain_wait": "5-60", "chat_retry_hours": "1-720", "chat_peer_rate": "5-6000"}

    def _tab_config(self):
        app, t, c = self.app, self.app.term, CHROME[self.app.theme]
        can = t.can_administer()
        self._label("Configuration (config.cf and hosting.cf)", bold=True, size=16)
        lab = self._label("config.cf and hosting.cf are sealed and in force." if t.config_trusted else
                          "A settings file is NOT sealed: its settings are ignored and the defaults apply until an "
                          "administrator re-seals (Security tab).", dim=t.config_trusted, size=12)
        if not t.config_trusted:
            lab.configure(fg=c["error"])
        for problem in t.config_problems:
            self._label("note: " + problem, dim=True, size=11, pady=(0, 2))
        self._config_vars = {}
        holder = tk.Frame(self.content, bg=c["panel"])        # the list is long: it scrolls (slider on the right)
        holder.pack(fill="both", expand=True, pady=(4, 6))
        cv = tk.Canvas(holder, width=596, height=300, highlightthickness=0, bg=c["panel"])
        bar = tk.Scrollbar(holder, command=cv.yview)
        cv.configure(yscrollcommand=bar.set)
        cv.pack(side="left", fill="both", expand=True)
        bar.pack(side="left", fill="y")
        grid = tk.Frame(cv, bg=c["panel"])
        cv.create_window(0, 0, window=grid, anchor="nw")
        wheel = lambda e: cv.yview_scroll(-1 if e.delta > 0 else 1, "units")
        cv.bind("<MouseWheel>", wheel)
        grid.bind("<MouseWheel>", wheel)
        for r, (key, value, default, source, in_file) in enumerate(t.config_rows()):
            shown = in_file if in_file is not None else value
            text = str(shown).lower() if isinstance(shown, bool) else str(shown)
            tk.Label(grid, text=key, anchor="w", width=20, bg=c["panel"], fg=c["panel_fg"],
                     font=app.mono).grid(row=r, column=0, sticky="w", pady=2)
            var = tk.StringVar(master=self.content, value=text)
            entry = tk.Entry(grid, textvariable=var, width=36 if key == "default_dock" else 10, relief="flat", bg=c["field"], fg=c["panel_fg"],
                             insertbackground=c["panel_fg"], highlightthickness=1,
                             highlightbackground=c["border"], highlightcolor=c["accent"],
                             disabledbackground=c["field"], disabledforeground=c["sub_fg"],
                             state="normal" if can else "disabled", font=("Helvetica", 12))
            entry.grid(row=r, column=1, padx=8, pady=2, ipady=2)
            tk.Label(grid, text="%s   (default %s)" % (self.CONFIG_HINTS.get(key, ""),
                                                      str(default).lower() if isinstance(default, bool) else default),
                     anchor="w", bg=c["panel"], fg=c["sub_fg"], font=("Helvetica", 11)).grid(row=r, column=2, sticky="w")
            self._config_vars[key] = var
        for w in grid.winfo_children():
            w.bind("<MouseWheel>", wheel)
        grid.update_idletasks()
        cv.configure(scrollregion=(0, 0, max(grid.winfo_reqwidth(), 580), max(grid.winfo_reqheight(), 300)))
        row = self._row()
        self._btn(row, "Save...", self.act_config_save, enabled=can, primary=True).pack(side="left", padx=(0, 8))
        self._btn(row, "Reload", lambda: self.show_tab("Config")).pack(side="left")
        self._label("Only administrators can change these. The file is part of the sealed boot files: a change only "
                    "takes effect after an administrator re-seals (Security tab > Re-seal). Until then the old "
                    "settings stay in force."
                    if can else "Only administrators can change these settings.", dim=True, size=11)

    def act_config_save(self):
        t = self.app.term
        if not t.can_administer():
            self.app.alert("Configuration", "Only administrators can do that.")
            return
        rows = {key: (value, in_file) for key, value, _d, _s, in_file in t.config_rows()}
        changes = {}
        for key, var in self._config_vars.items():
            text = var.get().strip()
            ok, parsed = core.config_value(key, text)
            if not ok:
                self.app.alert("Configuration", "%s: %s" % (key, parsed))
                return
            value, in_file = rows[key]
            if parsed != (in_file if in_file is not None else value):
                changes[key] = text
        if not changes:
            self.app.alert("Configuration", "Nothing changed.")
            return
        if not self.app.reauth("Change Configuration"):
            return
        ok, message = t.set_config_values(changes)
        if not ok:
            self.app.alert("Configuration", message)
            return
        if self.app.confirm("Configuration saved",
                            "Saved %d setting(s) to config.cf. TerminalOS only uses the file after an administrator "
                            "re-seals it. Re-seal now?" % len(changes), "Re-seal"):
            self.act_boot_seal(ask=False)
        self.show_tab("Config")

    def _role_of(self, name):
        t = self.app.term
        if name == t.default_admin():
            return "Default administrator"
        return "Administrator" if t.is_admin(name) else "Standard user"

    def _tab_accounts(self):
        app, t, c = self.app, self.app.term, CHROME[self.app.theme]
        me = t.current_user
        self._label("Accounts", bold=True, size=16)
        self._label("Signed in as %s  ·  %s" % (me, "root" if me == "root" else self._role_of(me)), dim=True)
        frame = tk.Frame(self.content, bg=c["panel"])
        frame.pack(fill="x", pady=(0, 8))
        self._users = sorted(t.users)
        self.users_list = tk.Listbox(frame, font=app.mono, activestyle="none", borderwidth=0,
                                     highlightthickness=1, highlightbackground=c["border"],
                                     exportselection=False, height=5, width=40,
                                     bg=TERM_THEMES[app.theme]["bg"], fg=TERM_THEMES[app.theme]["fg"],
                                     selectbackground=c["accent"], selectforeground=c["accent_fg"])
        self.users_list.pack(side="left", fill="x", expand=True)
        for name in self._users:
            tag = "  (you)" if name == me else ""
            self.users_list.insert("end", "%-18s %s%s" % (name, self._role_of(name), tag))
        can = t.can_administer()
        row = self._row()
        self._btn(row, "Make Administrator", self.act_grant, enabled=can, primary=True).pack(side="left", padx=(0, 8))
        self._btn(row, "Remove Administrator", self.act_revoke, enabled=can).pack(side="left")
        self._label("The first account ever created is the default administrator and always stays one."
                    if can else "Only administrators can change who is an administrator.",
                    dim=True, size=12)
        mine = me in t.users
        self._label("Your account", bold=True, pady=(10, 4))
        row = self._row()
        self._btn(row, "Change My Name...", lambda: self.act_rename(me), enabled=mine).pack(side="left", padx=(0, 8))
        self._btn(row, "Change My Password...", lambda: self.act_password(me), enabled=mine).pack(side="left")
        if can:
            self._label("Administrators", bold=True, pady=(10, 4))
            row = self._row()
            self._btn(row, "Rename Selected...", lambda: self.act_rename(None), enabled=True).pack(side="left", padx=(0, 8))
            self._btn(row, "Reset Selected Password...", lambda: self.act_password(None), enabled=True).pack(side="left")
            self._label("An administrator can change standard users. Another administrator can only be changed by the "
                        "default administrator, and the default administrator only by themselves.", dim=True, size=11)

    def _tab_security(self):
        app, t = self.app, self.app.term
        can = t.can_administer()
        me = t.current_user
        self._label("Security", bold=True, size=16)
        self._label("Root account", bold=True, pady=(0, 4))
        self._label("Root password: " + ("custom (set by an administrator)" if t.root_password_is_custom()
                                          else "built-in default"), dim=True)
        row = self._row()
        self._btn(row, "Switch to Root...", app.switch_to_root,
                  enabled=can and me != "root", primary=True).pack(side="left", padx=(0, 8))
        self._btn(row, "Set Root Password...", self.act_set_root_pw, enabled=can).pack(side="left", padx=(0, 8))
        self._btn(row, "Reset to Default", self.act_reset_root_pw,
                  enabled=can and t.root_password_is_custom()).pack(side="left")
        if can:
            self._label("Administrators can log in as root with their own password, without the RAM key.",
                        dim=True, size=12)
        else:
            self._label("Only administrators can log in as root or change its password.", dim=True, size=12)
        # ---- Boot Guard
        c = CHROME[app.theme]
        self._label("Boot Guard", bold=True, pady=(14, 4))
        rows, sealed_at = t.boot_status()
        bad = [n for n, state in rows if state != "OK"]
        self._label(("Sealed %s. " % sealed_at if sealed_at else "Not sealed. ") +
                    ("All boot files match the seal." if not bad else
                     "Changed since the seal: " + ", ".join(bad)), dim=not bad, size=12)
        for a in t.boot_alerts:
            lab = self._label("\u26a0 " + a, size=12, pady=(0, 3))
            lab.configure(fg=c["error"])
        row = self._row()
        self._btn(row, "Re-seal...", self.act_boot_seal, enabled=can).pack(side="left", padx=(0, 8))
        self._btn(row, "Factory Reset...", self.act_factory_reset, enabled=t.can_factory_reset()).pack(side="left")
        self._label("Detects edits made outside TerminalOS to the boot code and the admin / root-password "
                    "files. It cannot stop someone who can rewrite the program itself.", dim=True, size=11)

    def act_factory_reset(self):
        """Default administrator only: move every account and file to a backup folder and start from an empty system."""
        app, t = self.app, self.app.term
        if not t.can_factory_reset():
            app.alert("Factory Reset", "Only the default administrator can do that.")
            return
        if not app.reauth("Factory Reset"):
            return
        button, values = app.dialog("Factory Reset", "This moves EVERY account and file of this computer to a backup "
                                    "folder next to it, then starts the installer again. Type RESET to continue.",
                                    fields=[("Type RESET", False)], buttons=("Cancel", "Reset"))
        if button != "Reset" or values[0].strip() != "RESET":
            return
        ok, result = t.factory_reset()
        if not ok:
            app.alert("Factory Reset", result)
            return
        app.alert("Factory Reset", "Done. Your old data is in the folder  %s." % os.path.basename(result))
        app.force_logout()

    # ---- actions (each re-checks the rights and asks for the user's own password)
    def _selected_user(self):
        sel = self.users_list.curselection()
        if not sel:
            self.app.alert("Accounts", "Select an account first.")
            return None
        return self._users[sel[0]]

    def act_password(self, target):
        """Change my own password, or (administrators) reset the selected account's. Always asks for MY password first."""
        app, t = self.app, self.app.term
        target = target or self._selected_user()
        if not target:
            return
        if not t.may_manage_account(target):
            app.alert("Accounts", "You cannot change the password of '%s'." % target)
            return
        if not app.reauth("Change Password" if target == t.current_user else "Reset Password"):
            return
        button, values = app.dialog("Change Password" if target == t.current_user else "Reset Password",
                                    "New password for %s:" % target,
                                    fields=[("New password", True), ("Repeat the new password", True)],
                                    buttons=("Cancel", "Change"))
        if button != "Change":
            return
        if not values[0] or values[0] != values[1]:
            app.alert("Password", "The passwords are empty or do not match. Nothing was changed.")
            return
        ok, message = t.set_password(target, values[0])
        app.alert("Password", ("Password changed for '%s'." % target) if ok else message)

    def act_rename(self, target):
        """Change my own name, or (administrators) the selected account's. Always asks for MY password first."""
        app, t = self.app, self.app.term
        target = target or self._selected_user()
        if not target:
            return
        if not t.may_manage_account(target):
            app.alert("Accounts", "You cannot rename '%s'." % target)
            return
        if not app.reauth("Change Name"):
            return
        new = app.ask_string("Change Name", "New name for %s (letters and digits only):" % target, target)
        if new is None or not new.strip():
            return
        was_me = target == t.current_user
        ok, message = t.rename_user(target, new.strip())
        if not ok:
            app.alert("Accounts", message)
            return
        if was_me:
            app.desktop_user = new.strip()
            app.save_user_prefs()
            app.desktop_icons.refresh()
            app.rebuild_menubar()
        app.alert("Accounts", "'%s' is now '%s'." % (target, new.strip()))
        self.show_tab("Accounts")

    def act_grant(self):
        t = self.app.term
        name = self._selected_user()
        if not name:
            return
        if not t.can_administer():
            self.app.alert("Accounts", "Only administrators can do that.")
            return
        if t.is_admin(name):
            self.app.alert("Accounts", "'%s' is already an administrator." % name)
            return
        if not self.app.reauth("Make Administrator"):
            return
        ok, message = t.grant_admin(name)
        if not ok:
            self.app.alert("Accounts", message)
        self.show_tab("Accounts")

    def act_revoke(self):
        t = self.app.term
        name = self._selected_user()
        if not name:
            return
        if not t.can_administer():
            self.app.alert("Accounts", "Only administrators can do that.")
            return
        if not t.is_admin(name):
            self.app.alert("Accounts", "'%s' is not an administrator." % name)
            return
        if name == t.default_admin():
            self.app.alert("Accounts", "'%s' is the default administrator (the first account created) "
                                       "and always stays an administrator." % name)
            return
        if not self.app.reauth("Remove Administrator"):
            return
        ok, message = t.revoke_admin(name)
        if not ok:
            self.app.alert("Accounts", message)
        self.show_tab("Accounts")

    def act_set_root_pw(self):
        t = self.app.term
        if not t.can_administer():
            self.app.alert("Security", "Only administrators can do that.")
            return
        if not self.app.reauth("Set Root Password"):
            return
        button, values = self.app.dialog(
            "Set Root Password", "Choose a new password for the root account.",
            fields=[("New root password", True), ("Confirm password", True)], buttons=("Cancel", "Set"))
        if button != "Set":
            return
        if values[0] != values[1]:
            self.app.alert("Set Root Password", "The passwords do not match.")
            return
        ok, message = t.set_root_password(values[0])
        self.app.alert("Set Root Password", message)
        self.show_tab("Security")

    def act_reset_root_pw(self):
        t = self.app.term
        if not t.can_administer():
            self.app.alert("Security", "Only administrators can do that.")
            return
        if not self.app.reauth("Reset Root Password"):
            return
        if self.app.confirm("Reset Root Password", "Go back to the built-in root password?", "Reset"):
            ok, message = t.reset_root_password()
            self.app.alert("Reset Root Password", message)
        self.show_tab("Security")

    def act_boot_seal(self, ask=True):
        t = self.app.term
        if not t.can_administer():
            self.app.alert("Boot Guard", "Only administrators can do that.")
            return
        if not self.app.reauth("Re-seal Boot Files"):
            return
        if (not ask) or self.app.confirm("Re-seal Boot Files",
                                         "Trust the boot code, config.cf and the admin / root-password files exactly "
                                         "as they are now? Only do this after you have reviewed any change.", "Re-seal"):
            if t.boot_seal(t.current_user):
                self.app.alert("Boot Guard", "Sealed. The current files are the new trusted baseline.")
        self.show_tab("Security")

    def menus(self):
        return [("View", [(n, lambda n=n: self.show_tab(n)) for n in self.TABS])]


class PluginAppWindow:
    """The handle a plugin's builder(win) receives. Everything here runs on the GUI thread.

    win.frame            a tk.Frame to fill with your widgets
    win.theme            colours of the current appearance (bg, fg, panel, accent, ... , dark)
    win.mono_font        the terminal's monospace font
    win.user / win.is_admin
    win.set_title(text)  window title (" - plugin" is always appended)
    win.set_menus([(title, [(label, callback), None, ...]), ...])   menu bar entries
    win.on_theme_change(cb) / win.on_close(cb)
    win.after(ms, fn)    run fn later on the GUI thread (cancelled when the window closes)
    win.run(command)     run a NON-interactive terminal command and get its output as text
    win.run_in_terminal(command, on_done)   ask the person in a temporary Terminal window (installers, pm flash)
    win.alert / win.confirm / win.ask    in-app dialogs
    win.close()
    """

    def __init__(self, window):
        self._w = window

    @property
    def frame(self):
        return self._w.body

    @property
    def name(self):
        return self._w.plugin_name

    @property
    def theme(self):
        app = self._w.app
        theme = dict(CHROME[app.theme])
        t = TERM_THEMES[app.theme]
        theme.update(dark=(app.theme == "dark"), term_bg=t["bg"], term_fg=t["fg"])
        return theme

    @property
    def mono_font(self):
        return self._w.app.mono

    @property
    def user(self):
        return self._w.app.term.current_user

    @property
    def is_admin(self):
        t = self._w.app.term
        return t.current_user is not None and (t.current_user == "root" or t.is_admin(t.current_user))

    def set_title(self, text):
        self._w.set_title(str(text)[:60] + " — plugin")

    def set_menus(self, menus):
        clean = []
        for title, items in menus:
            entries = []
            for it in items:
                entries.append(None if it is None else (str(it[0]), it[1]))
            clean.append((str(title)[:24], entries))
        self._w.menus_spec = clean
        if self._w.app.active is self._w:
            self._w.app.rebuild_menubar()

    def on_theme_change(self, callback):
        self._w.theme_callbacks.append(callback)

    def on_close(self, callback):
        self._w.close_callbacks.append(callback)

    def after(self, ms, fn):
        def wrapped():
            if self._w.winfo_exists():
                fn()
        ident = self._w.after(ms, wrapped)
        self._w.after_ids.append(ident)
        return ident

    def run(self, command):
        return self._w.app.run_command_from_gui(command)

    def run_in_terminal(self, command, on_done=None):
        """Run a command that needs the person's permission or input (an installer, `pm flash`, ...).
        A temporary Terminal window opens, names this app, shows the exact command and waits for y/n; its
        questions are answered there. on_done(output, ok) is called later on the GUI thread.
        Returns False at once if it could not be opened (not allowed command, another one still open)."""
        return self._w.app.run_in_temp_shell(self._w.plugin_name, command, on_done)

    def open_shell(self, reason="", on_done=None, suggest=""):
        """Ask the person for a TEMPORARY SHELL they can use (an installer, several set-up steps, anything
        that needs commands and questions). A small Terminal window opens, names this app and asks y/n; after
        yes it is a real shell that only the PERSON types in. The app cannot type into it and cannot read
        what is typed or printed. `reason` (100 chars) is shown in the question; `suggest` (200 chars) may
        name a command you want them to run (shown, never run for them). on_done(output, ok) is called later
        on the GUI thread: ok is True if they allowed it (output is always empty). Check the result with
        win.run("ls") or similar afterwards. Returns False at once if it could not open (another permission
        window is open, nobody logged in)."""
        return self._w.app.open_temp_shell(self._w.plugin_name, reason, on_done, suggest)

    def alert(self, title, message):
        self._w.app.alert(str(title), str(message))

    def confirm(self, title, message, ok_label="OK"):
        return self._w.app.confirm(str(title), str(message), ok_label)

    def ask(self, title, prompt, initial=""):
        return self._w.app.ask_string(str(title), str(prompt), initial)

    def close(self):
        self._w.close()


class PluginWindow(Window):
    """A window for a GUI app registered by a plugin (register_app). The plugin's code runs
    in-process like every plugin, so this adds no new privileges; the title bar, menu bar and Dock
    always say 'plugin' so it cannot pass itself off as a built-in app."""

    def __init__(self, app, name):
        spec = app.term.gui_apps[name]
        w, h = spec["size"]
        super().__init__(app, name + " — plugin", w, h, 240, 100)
        self.plugin_name = name
        self.app_name = name + " (plugin)"
        self.menus_spec = []
        self.theme_callbacks = []
        self.close_callbacks = []
        self.after_ids = []
        self.api = PluginAppWindow(self)
        self.apply_theme()
        try:
            spec["builder"](self.api)
        except Exception:
            self._show_error(traceback.format_exc())

    def _show_error(self, text):
        c = CHROME[self.app.theme]
        for child in self.body.winfo_children():
            child.destroy()
        tk.Label(self.body, text="This plugin app failed to start:", bg=c["panel"], fg=c["error"],
                 font=("Helvetica", 14, "bold")).pack(anchor="w", padx=16, pady=(16, 4))
        tk.Label(self.body, text=text[-1200:], bg=c["panel"], fg=c["sub_fg"], justify="left",
                 anchor="w", wraplength=max(self.geo[2] - 48, 200), font=self.app.mono).pack(
            anchor="w", padx=16)
        print("[app %s] failed to start:\n%s" % (self.plugin_name, text), file=sys.stderr)

    def apply_content_theme(self):
        if not hasattr(self, "theme_callbacks"):
            return
        self.body.configure(bg=CHROME[self.app.theme]["panel"])
        for cb in list(self.theme_callbacks):
            try:
                cb()
            except Exception:
                print("[app %s] theme callback error:\n%s" % (self.plugin_name, traceback.format_exc()),
                      file=sys.stderr)

    def menus(self):
        return self.menus_spec

    def close(self):
        for cb in list(self.close_callbacks):
            try:
                cb()
            except Exception:
                print("[app %s] close callback error:\n%s" % (self.plugin_name, traceback.format_exc()),
                      file=sys.stderr)
        for ident in self.after_ids:
            try:
                self.after_cancel(ident)
            except tk.TclError:
                pass
        self.destroy_window()


# --------------------------------------------------------------- login screen
class InstallerOverlay(tk.Frame):
    """The Setup Assistant: shown over the login screen on a computer nobody installed yet (and again after a
    factory reset). It only collects choices and shows progress; the work is installer.Installer.run(), the same
    code the text installer uses. 'Try TerminalOS' starts a temporary guest session (Terminal.enter_live_mode)."""
    STEPS = ("Welcome", "Computer", "Account", "Root", "Appearance", "Software", "Install")

    def __init__(self, app, inst_module):
        super().__init__(app.root, bg="#101014")
        self.app = app
        self.mod = inst_module
        self.inst = inst_module.Installer(app.term)
        self.step = 0
        self.vars = {}
        self.busy = False
        self.canvas = tk.Canvas(self, highlightthickness=0, bd=0, bg="#101014")
        self.canvas.place(x=0, y=0, relwidth=1, relheight=1)
        self.canvas.bind("<Configure>", lambda e: self.after_idle(self._background))
        c = CHROME[app.theme]
        self.card = tk.Frame(self, bg=c["panel"], highlightthickness=1, highlightbackground=c["border"])
        self.card.place(relx=0.5, rely=0.5, anchor="center", width=760, height=540)
        self.side = tk.Frame(self.card, bg=c["menubar"], width=190)
        self.side.pack(side="left", fill="y")
        self.side.pack_propagate(False)
        self.main = tk.Frame(self.card, bg=c["panel"])
        self.main.pack(side="left", fill="both", expand=True, padx=26, pady=20)
        self.place(x=0, y=0, relwidth=1, relheight=1)
        self.lift()
        self.show_step(0)

    def _background(self):
        w, h = max(self.canvas.winfo_width(), 400), max(self.canvas.winfo_height(), 300)
        self.canvas.delete("all")
        self.app.draw_wallpaper(self.canvas, w, h)

    # ---- widgets
    def _c(self):
        return CHROME[self.app.theme]

    def _label(self, text, size=13, bold=False, dim=False, pady=(0, 8), anchor="w", wrap=480):
        c = self._c()
        lab = tk.Label(self.body, text=text, anchor=anchor, justify="left", wraplength=wrap, bg=c["panel"],
                       fg=c["sub_fg"] if dim else c["panel_fg"], font=("Helvetica", size, "bold" if bold else "normal"))
        lab.pack(anchor=anchor, pady=pady)
        return lab

    def _button(self, parent, text, command, primary=False, enabled=True):
        c = self._c()
        b = tk.Label(parent, text=text, padx=16, pady=7, cursor="hand2" if enabled else "arrow",
                     bg=c["accent"] if primary and enabled else c["btn"],
                     fg=(c["accent_fg"] if primary else c["btn_fg"]) if enabled else c["title_dim"],
                     font=("Helvetica", 13, "bold" if primary else "normal"))
        if enabled:
            b.bind("<Button-1>", lambda e: command())
        return b

    def _entry(self, key, label, secret=False, initial=""):
        c = self._c()
        self._label(label, 12, dim=True, pady=(6, 2))
        var = self.vars.setdefault(key, tk.StringVar(master=self, value=initial))
        e = tk.Entry(self.body, textvariable=var, show="\u2022" if secret else "", width=34, relief="flat",
                     bg=c["field"], fg=c["panel_fg"], insertbackground=c["panel_fg"], highlightthickness=1,
                     highlightbackground=c["border"], highlightcolor=c["accent"], font=("Helvetica", 14))
        e.pack(anchor="w", ipady=4)
        return e

    def _choice(self, key, options, initial):
        """Radio-style buttons: options = [(value, text)]."""
        c = self._c()
        var = self.vars.setdefault(key, tk.StringVar(master=self, value=initial))
        row = tk.Frame(self.body, bg=c["panel"])
        row.pack(anchor="w", pady=4)
        buttons = []

        def paint():
            for value, b in buttons:
                on = var.get() == value
                b.configure(bg=c["accent"] if on else c["btn"], fg=c["accent_fg"] if on else c["btn_fg"])

        for value, text in options:
            b = tk.Label(row, text=text, padx=14, pady=6, cursor="hand2", font=("Helvetica", 12))
            b.bind("<Button-1>", lambda e, v=value: (var.set(v), paint()))
            b.pack(side="left", padx=(0, 6))
            buttons.append((value, b))
        paint()
        return var

    def _check(self, key, text, initial=True):
        c = self._c()
        var = self.vars.setdefault(key, tk.BooleanVar(master=self, value=initial))
        row = tk.Frame(self.body, bg=c["panel"])
        row.pack(anchor="w", pady=4, fill="x")
        box = tk.Label(row, cursor="hand2", bg=c["panel"], font=("Helvetica", 18))
        box.pack(side="left", padx=(0, 8))
        tk.Label(row, text=text, anchor="w", justify="left", wraplength=440, bg=c["panel"], fg=c["panel_fg"],
                 font=("Helvetica", 12)).pack(side="left")

        def paint():
            box.configure(text="\u2611" if var.get() else "\u2610", fg=c["accent"] if var.get() else c["sub_fg"])
        box.bind("<Button-1>", lambda e: (var.set(not var.get()), paint()))
        paint()
        return var

    # ---- frame of one step
    def show_step(self, n):
        self.step = max(0, min(len(self.STEPS) - 1, n))
        c = self._c()
        for child in self.side.winfo_children() + self.main.winfo_children():
            child.destroy()
        tk.Label(self.side, text="TerminalOS", bg=c["menubar"], fg=c["menu_fg"], font=("Helvetica", 17, "bold")).pack(anchor="w", padx=18, pady=(22, 2))
        tk.Label(self.side, text="Setup", bg=c["menubar"], fg=c["sub_fg"], font=("Helvetica", 12)).pack(anchor="w", padx=18, pady=(0, 18))
        for i, name in enumerate(self.STEPS):
            mark = "\u25cf " if i == self.step else ("\u2713 " if i < self.step else "\u25cb ")
            tk.Label(self.side, text=mark + name, bg=c["menubar"], anchor="w",
                     fg=c["menu_fg"] if i == self.step else c["sub_fg"],
                     font=("Helvetica", 13, "bold" if i == self.step else "normal")).pack(fill="x", padx=18, pady=3)
        self.title = tk.Label(self.main, text="", bg=c["panel"], fg=c["panel_fg"], anchor="w", font=("Helvetica", 22, "bold"))
        self.title.pack(anchor="w")
        self.body = tk.Frame(self.main, bg=c["panel"])
        self.body.pack(fill="both", expand=True, pady=(10, 0))
        self.message = tk.Label(self.main, text="", bg=c["panel"], fg=c["error"], anchor="w", justify="left",
                                wraplength=500, font=("Helvetica", 12))
        self.message.pack(anchor="w", fill="x")
        self.nav = tk.Frame(self.main, bg=c["panel"])
        self.nav.pack(fill="x", pady=(8, 0))
        getattr(self, "_step_" + self.STEPS[self.step].lower())()

    def _nav(self, back=True, next_text="Continue", next_cmd=None):
        if back and self.step > 0:
            self._button(self.nav, "Back", lambda: self.show_step(self.step - 1)).pack(side="left")
        self._button(self.nav, next_text, next_cmd or self.next, primary=True).pack(side="right")

    def next(self):
        error = self._collect()
        if error:
            self.message.configure(text=error)
            return
        self.show_step(self.step + 1)

    def _collect(self):
        """Take the values of the current step into the Installer; return an error text or ''."""
        v, inst, name = self.vars, self.inst, self.STEPS[self.step]
        if name == "Computer":
            error = inst.check_hostname(v["host"].get().strip())
            if not error:
                inst.hostname = v["host"].get().strip()
            return error
        if name == "Account":
            account, pw, pw2 = v["account"].get().strip(), v["pw"].get(), v["pw2"].get()
            error = inst.check_account(account, pw, pw2)
            if not error:
                inst.account, inst.password = account, pw
            return error
        if name == "Root":
            inst.root_custom = v["rootmode"].get() == "own"
            if inst.root_custom:
                error = inst.check_root(v["rpw"].get(), v["rpw2"].get())
                if error:
                    return error
                inst.root_password = v["rpw"].get()
            return ""
        if name == "Appearance":
            inst.theme = v["theme"].get()
            inst.wallpaper = int(v["wall"].get())
            inst.dock = [n for n in core.DESKTOP_APPS if v["dock_" + n].get()]
            return ""
        if name == "Software":
            for key, _, _ in inst.available_software():
                inst.software[key] = bool(v["sw_" + key].get())
            return ""
        return ""

    # ---- the steps
    def _step_welcome(self):
        self.title.configure(text="Welcome to TerminalOS")
        self._label("This computer does not have TerminalOS installed yet. Install it to create your own account and "
                    "keep your files, or try it first: a temporary guest session that is deleted when you leave.", 13, dim=True)
        row = tk.Frame(self.body, bg=self._c()["panel"])
        row.pack(anchor="w", pady=(18, 4))
        self._button(row, "Install TerminalOS", lambda: self.show_step(1), primary=True).pack(side="left", padx=(0, 10))
        self._button(row, "Try TerminalOS", self.app.start_live).pack(side="left", padx=(0, 10))
        self._button(row, "Shut Down", self.app.shut_down).pack(side="left")
        self._label("Installing takes about a minute.", 11, dim=True, pady=(14, 0))

    def _step_computer(self):
        self.title.configure(text="Name your computer")
        self._label("The name is shown in the Terminal prompt, e.g. you@name:~$.", 13, dim=True)
        self._entry("host", "Computer name", initial=self.inst.hostname).focus_set()
        self._label("Lowercase letters, digits and '-', starting with a letter.", 11, dim=True, pady=(6, 0))
        self._nav()

    def _step_account(self):
        self.title.configure(text="Create your account")
        self._label("You become the administrator of this computer.", 13, dim=True)
        self._entry("account", "User name", initial=self.inst.account).focus_set()
        self._entry("pw", "Password", secret=True)
        self._entry("pw2", "Password again", secret=True)
        self._nav()

    def _step_root(self):
        self.title.configure(text="The root account")
        self._label("Root can change anything. You can keep the built-in root password or choose your own.", 13, dim=True)
        mode = self._choice("rootmode", [("builtin", "Keep the built-in one"), ("own", "Choose my own")],
                            "own" if self.inst.root_custom else "builtin")
        holder = tk.Frame(self.body, bg=self._c()["panel"])
        holder.pack(anchor="w", fill="x")
        saved_body = self.body
        self.body = holder
        self._entry("rpw", "Root password (at least 8 characters)", secret=True)
        self._entry("rpw2", "Root password again", secret=True)
        self.body = saved_body
        self._nav()

    def _step_appearance(self):
        self.title.configure(text="Appearance")
        self._choice("theme", [("dark", "Dark"), ("light", "Light")], self.inst.theme)
        self._label("Wallpaper", 12, dim=True, pady=(10, 2))
        var = self.vars.setdefault("wall", tk.StringVar(master=self, value=str(self.inst.wallpaper)))
        row = tk.Frame(self.body, bg=self._c()["panel"])
        row.pack(anchor="w")
        swatches = []

        def paint():
            for i, cv in enumerate(swatches):
                cv.configure(highlightbackground=self._c()["accent"] if str(i) == var.get() else self._c()["panel"], highlightthickness=3)
        for i, (c1, c2) in enumerate(WALLPAPERS[:16]):
            cv = tk.Canvas(row, width=36, height=24, highlightthickness=3, bd=0, cursor="hand2")
            cv.create_rectangle(0, 0, 36, 12, fill=c1, outline="")
            cv.create_rectangle(0, 12, 36, 24, fill=c2, outline="")
            cv.bind("<Button-1>", lambda e, i=i: (var.set(str(i)), paint()))
            cv.grid(row=i // 8, column=i % 8, padx=2, pady=2)
            swatches.append(cv)
        paint()
        self._label("Apps in the Dock", 12, dim=True, pady=(12, 2))
        for name in core.DESKTOP_APPS:
            self._check("dock_" + name, name, name in self.inst.dock)
        self._nav()

    def _step_software(self):
        self.title.configure(text="Software")
        avail = self.inst.available_software()
        if not avail:
            self._label("No extra software comes with this copy of TerminalOS.", 13, dim=True)
        else:
            self._label("Copied into your home folder. You can load it later with  pm flash <file>.", 13, dim=True)
            for key, filename, description in avail:
                self._check("sw_" + key, filename + "\n" + description, self.inst.software.get(key, True))
        self._nav(next_text="Review")

    def _step_install(self):
        self.title.configure(text="Ready to install")
        for label, value in self.inst.summary():
            row = tk.Frame(self.body, bg=self._c()["panel"])
            row.pack(anchor="w", fill="x", pady=2)
            tk.Label(row, text=label, width=14, anchor="w", bg=self._c()["panel"], fg=self._c()["sub_fg"], font=("Helvetica", 12)).pack(side="left")
            tk.Label(row, text=value, anchor="w", justify="left", wraplength=360, bg=self._c()["panel"],
                     fg=self._c()["panel_fg"], font=("Helvetica", 12)).pack(side="left")
        self._nav(next_text="Install", next_cmd=self.begin_install)

    # ---- installing (on a helper thread; the screen only shows progress)
    def begin_install(self):
        if self.busy:
            return
        self.busy = True
        c = self._c()
        for child in self.body.winfo_children() + self.nav.winfo_children():
            child.destroy()
        self.message.configure(text="")
        self.title.configure(text="Installing TerminalOS")
        self.task_labels = []
        for label, _fn in self.inst.tasks():
            row = tk.Frame(self.body, bg=c["panel"])
            row.pack(anchor="w", fill="x", pady=3)
            mark = tk.Label(row, text="\u25cb", width=2, bg=c["panel"], fg=c["sub_fg"], font=("Helvetica", 14))
            mark.pack(side="left")
            tk.Label(row, text=label, anchor="w", bg=c["panel"], fg=c["panel_fg"], font=("Helvetica", 13)).pack(side="left")
            self.task_labels.append(mark)
        self.bar = tk.Canvas(self.body, width=460, height=10, highlightthickness=0, bg=c["btn"])
        self.bar.pack(anchor="w", pady=(16, 0))
        self.bar_fill = self.bar.create_rectangle(0, 0, 0, 10, fill=c["accent"], outline="")
        events = self.app.events

        def progress(index, total, label, state):
            events.put(("call", lambda: self._progress(index, total, state)))

        def work():
            try:
                ok, message = self.inst.run(progress, pause=0.4)
            except Exception as e:                       # never leave the assistant hanging
                ok, message = False, "%s: %s" % (type(e).__name__, e)
            events.put(("call", lambda: self._finished(ok, message)))
        threading.Thread(target=work, name="installer", daemon=True).start()

    def _progress(self, index, total, state):
        if not self.winfo_exists() or index >= len(self.task_labels):
            return
        c = self._c()
        mark = self.task_labels[index]
        mark.configure(text={"start": "\u25d4", "done": "\u2713", "fail": "\u2717"}[state],
                       fg={"start": c["accent"], "done": "#30d158", "fail": c["error"]}[state])
        done = index + (1 if state == "done" else 0)
        self.bar.coords(self.bar_fill, 0, 0, 460 * done / float(total), 10)

    def _finished(self, ok, message):
        if not self.winfo_exists():
            return
        self.busy = False
        c = self._c()
        if ok:
            self.title.configure(text="TerminalOS is installed")
            self._label("Computer '%s', administrator '%s'. Log in to start." % (self.inst.hostname, self.inst.account), 13, dim=True, pady=(16, 0))
            self._button(self.nav, "Log In", self.finish, primary=True).pack(side="right")
        else:
            self.title.configure(text="The installation stopped")
            self.message.configure(text=message)
            self._button(self.nav, "Try Again", lambda: self.show_step(len(self.STEPS) - 1), primary=True).pack(side="right")
            self._button(self.nav, "Back", lambda: self.show_step(1)).pack(side="left")

    def finish(self):
        self.app.installer_done(self.inst.account)


class LoginScreen(tk.Frame):
    def __init__(self, app):
        super().__init__(app.root)
        self.app = app
        self.selected = None
        self.busy = False
        self.error = ""
        self.canvas = tk.Canvas(self, highlightthickness=0)
        self.canvas.pack(fill="both", expand=True)
        self.pw = tk.Entry(self.canvas, show=MASK_CHAR, justify="center", font=("Helvetica", 15),
                           width=20, relief="flat", borderwidth=0, highlightthickness=1)
        self.pw.bind("<Return>", lambda e: self.submit())
        self.name = tk.Entry(self.canvas, justify="center", font=("Helvetica", 15), width=20, relief="flat",
                             borderwidth=0, highlightthickness=1)        # used when login_hide_users is on
        self.name.bind("<Return>", lambda e: self.pw.focus_set())
        self.canvas.bind("<Configure>", lambda e: self.after_idle(self.redraw))
        self.place(x=0, y=0, relwidth=1, relheight=1)

    def users(self):
        return sorted(self.app.term.users)

    def hidden(self):
        """login_hide_users: no account names on the screen, the person types theirs (only once accounts exist)."""
        return bool(self.app.term.config["login_hide_users"]) and bool(self.app.term.users)

    def refresh(self, select=None):
        users = self.users()
        if select in users:
            self.selected = select
        elif self.selected not in users:
            self.selected = users[0] if users else None
        self.redraw()

    def show(self):
        self.busy = False
        self.error = ""
        self.pw.delete(0, "end")
        self.name.delete(0, "end")
        self.place(x=0, y=0, relwidth=1, relheight=1)
        self.lift()
        self.refresh()
        (self.name if self.hidden() else self.pw).focus_set()

    def hide(self):
        self.place_forget()

    def select(self, name):
        if self.busy:
            return
        self.selected = name
        self.error = ""
        self.pw.delete(0, "end")
        self.redraw()
        self.pw.focus_set()

    def redraw(self):
        c = self.canvas
        w, h = max(c.winfo_width(), 400), max(c.winfo_height(), 300)
        ch = CHROME[self.app.theme]
        c.delete("all")
        self.app.draw_wallpaper(c, w, h)
        c.create_text(w // 2, h * 0.16, text=time.strftime("%H:%M"), tags="clock",
                      fill="#ffffff", font=("Helvetica", 64, "bold"))
        c.create_text(w // 2, h * 0.16 + 54, text=time.strftime("%A, %d %B"), tags="date",
                      fill="#e8e8ee", font=("Helvetica", 16))
        alerts = self.app.term.boot_alerts
        if alerts:
            msg = "\u26a0 Boot Guard: " + alerts[0] + ("   (+%d more)" % (len(alerts) - 1) if len(alerts) > 1 else "")
            rrect(c, w * 0.12, 14, w * 0.88, 74, 10, fill="#7a1f1f", outline="#ff6b6b", tags="bootwarn")
            c.create_text(w // 2, 44, text=msg, fill="#ffffff", font=("Helvetica", 12), width=w * 0.74,
                          justify="center", tags="bootwarn")
            c.create_text(w // 2, 92, text="Recovery...", fill="#ffffff", font=("Helvetica", 12, "underline"), tags="recovery")
            c.tag_bind("recovery", "<Button-1>", lambda e: self.app.root.after(0, self.app.recovery_dialog))
        hidden = self.hidden()
        users = [] if hidden else self.users()[:8]
        cy = h * 0.42
        if not users:
            c.create_text(w // 2, cy, text="No accounts yet. Create one to get started.",
                          fill="#ffffff", font=("Helvetica", 15))
        spacing = 120
        x0 = w // 2 - (len(users) - 1) * spacing // 2
        for i, name in enumerate(users):
            cx = x0 + i * spacing
            r = 38
            if name == self.selected:
                c.create_oval(cx - r - 6, cy - r - 6, cx + r + 6, cy + r + 6, outline="#ffffff",
                              width=3, tags=("user:" + name,))
            color = AVATAR_COLORS[sum(map(ord, name)) % len(AVATAR_COLORS)]
            c.create_oval(cx - r, cy - r, cx + r, cy + r, fill=color, outline="",
                          tags=("user:" + name,))
            c.create_text(cx, cy, text=name[0].upper(), fill="#ffffff",
                          font=("Helvetica", 30, "bold"), tags=("user:" + name,))
            c.create_text(cx, cy + r + 20, text=name, fill="#ffffff",
                          font=("Helvetica", 13, "bold" if name == self.selected else "normal"),
                          tags=("user:" + name,))
            if self.app.term.is_admin(name):
                c.create_text(cx, cy + r + 38, text="Administrator", fill="#d8d8e0",
                              font=("Helvetica", 11), tags=("admin:" + name,))
            c.tag_bind("user:" + name, "<Button-1>", lambda e, n=name: self.select(n))
        if hidden:
            self.selected = self.name.get().strip() or None
            for e in (self.name, self.pw):
                e.configure(bg=ch["field"], fg=ch["panel_fg"], insertbackground=ch["panel_fg"],
                            highlightbackground=ch["border"], highlightcolor=ch["accent"],
                            state="disabled" if self.busy else "normal",
                            disabledbackground=ch["field"], disabledforeground=ch["sub_fg"])
            c.create_text(w // 2, h * 0.36 - 14, text="User name", fill="#e8e8ee", font=("Helvetica", 12))
            c.create_window(w // 2, h * 0.36 + 22, window=self.name, height=34)
            c.create_text(w // 2, h * 0.36 + 62, text="Password", fill="#e8e8ee", font=("Helvetica", 12))
            c.create_window(w // 2, h * 0.36 + 98, window=self.pw, height=34)
            label = "Signing in..." if self.busy else "Log In"
            rrect(c, w // 2 - 60, h * 0.36 + 130, w // 2 + 60, h * 0.36 + 162, 10, fill=ch["accent"], outline="", tags="login")
            c.create_text(w // 2, h * 0.36 + 146, text=label, fill=ch["accent_fg"], font=("Helvetica", 13, "bold"), tags="login")
            c.tag_bind("login", "<Button-1>", lambda e: self.submit())
            if self.error:
                c.create_text(w // 2, h * 0.36 + 186, text=self.error, fill="#ffb3b3", font=("Helvetica", 13),
                              width=w * 0.7, justify="center", tags="error")
        elif self.selected:
            self.pw.configure(bg=ch["field"], fg=ch["panel_fg"], insertbackground=ch["panel_fg"],
                              highlightbackground=ch["border"], highlightcolor=ch["accent"],
                              state="disabled" if self.busy else "normal",
                              disabledbackground=ch["field"], disabledforeground=ch["sub_fg"])
            c.create_text(w // 2, h * 0.62 - 28, text="Password", fill="#e8e8ee",
                          font=("Helvetica", 12))
            c.create_window(w // 2, h * 0.62 + 8, window=self.pw, height=34)
            label = "Signing in..." if self.busy else "Log In"
            rrect(c, w // 2 - 60, h * 0.62 + 40, w // 2 + 60, h * 0.62 + 72, 10,
                  fill=ch["accent"], outline="", tags="login")
            c.create_text(w // 2, h * 0.62 + 56, text=label, fill=ch["accent_fg"],
                          font=("Helvetica", 13, "bold"), tags="login")
            c.tag_bind("login", "<Button-1>", lambda e: self.submit())
        if self.error and not hidden:
            c.create_text(w // 2, h * 0.62 + 96, text=self.error, fill="#ffb3b3",
                          font=("Helvetica", 13), width=w * 0.7, justify="center", tags="error")
        if not hidden:                                   # with hidden names nobody at the screen may add accounts
            c.create_text(w // 2 - 90, h - 36, text="New User...", fill="#ffffff",
                          font=("Helvetica", 13, "underline"), tags="newuser")
        c.create_text(w // 2 + (90 if not hidden else 0), h - 36, text="Shut Down", fill="#ffffff",
                      font=("Helvetica", 13, "underline"), tags="shutdown")
        c.tag_bind("newuser", "<Button-1>", lambda e: self.app.new_user_dialog())
        c.tag_bind("shutdown", "<Button-1>", lambda e: self.app.shut_down())

    def tick(self):
        if self.winfo_ismapped():
            self.canvas.itemconfigure("clock", text=time.strftime("%H:%M"))
            self.canvas.itemconfigure("date", text=time.strftime("%A, %d %B"))

    def submit(self):
        if self.hidden():
            self.selected = self.name.get().strip() or None
        if self.busy or not self.selected:
            return
        self.busy = True
        self.error = ""
        password = self.pw.get()
        self.pw.delete(0, "end")
        self.redraw()
        self.app.requests.put(("login", self.selected, password))

    def failed(self, message):
        self.busy = False
        self.error = message or "Authentication failed."
        self.redraw()
        self.pw.focus_set()
        if self.hidden():
            self.name.delete(0, "end")                  # a wrong guess does not leave the name on the screen
            self.redraw()
            self.name.focus_set()


# ------------------------------------------------------------------- dock
# ---------------------------------------------------------------- app icons, Dock, Launcher
def draw_icon(cv, app, name, x, y, s, tag):
    """Draw the icon of an app (built-in, Launcher or plugin) at x, y with side s. Items carry `tag`."""
    k = s / 56.0
    R = lambda v: int(round(v * k))
    tg = (tag,)
    r = max(6, R(12))
    cx, cy = x + s // 2, y + s // 2
    if name == "Terminal":
        rrect(cv, x, y, x + s, y + s, r, fill="#1c1c1e", outline="#5a5a60", tags=tg)
        cv.create_text(cx, cy, text=">_", fill="#30d158", tags=tg, font=("Menlo", max(8, R(20)), "bold"))
    elif name == "Files":
        rrect(cv, x, y, x + s, y + s, r, fill="#3a8dff", outline="", tags=tg)
        cv.create_rectangle(x + R(11), y + R(16), x + R(26), y + R(22), fill="#d9ecff", outline="", tags=tg)
        cv.create_rectangle(x + R(11), y + R(21), x + s - R(11), y + s - R(14), fill="#ffffff", outline="", tags=tg)
    elif name == "Browser":
        rrect(cv, x, y, x + s, y + s, r, fill="#1e90ff", outline="", tags=tg)
        rad = R(17)
        cv.create_oval(cx - rad, cy - rad, cx + rad, cy + rad, outline="#ffffff", width=2, tags=tg)
        cv.create_oval(cx - R(7), cy - rad, cx + R(7), cy + rad, outline="#ffffff", width=2, tags=tg)
        cv.create_line(cx - rad, cy, cx + rad, cy, fill="#ffffff", width=2, tags=tg)
    elif name == "Settings":
        rrect(cv, x, y, x + s, y + s, r, fill="#8e8e93", outline="", tags=tg)
        cv.create_text(cx, cy - 1, text="⚙", fill="#ffffff", tags=tg, font=("Helvetica", max(10, R(34))))
    elif name == "Photos":
        rrect(cv, x, y, x + s, y + s, r, fill="#ffffff", outline="#d0d0d6", tags=tg)
        colors = ("#ff453a", "#ff9f0a", "#ffd60a", "#30d158", "#64d2ff", "#0a84ff", "#bf5af2", "#ff375f")
        for i, col in enumerate(colors):
            a = i * math.pi / 4
            px, py, pr = cx + R(11) * math.cos(a), cy + R(11) * math.sin(a), R(7)
            cv.create_oval(px - pr, py - pr, px + pr, py + pr, fill=col, outline="", tags=tg)
    elif name == "Messages":
        rrect(cv, x, y, x + s, y + s, r, fill="#30d158", outline="", tags=tg)
        cv.create_oval(x + R(11), y + R(12), x + s - R(11), y + s - R(19), fill="#ffffff", outline="", tags=tg)
        cv.create_polygon(x + R(16), y + s - R(22), x + R(14), y + s - R(10), x + R(27), y + s - R(20), fill="#ffffff", outline="", tags=tg)
    elif name == "Marketplace":
        rrect(cv, x, y, x + s, y + s, r, fill="#ff9f0a", outline="", tags=tg)
        cv.create_polygon(x + R(14), y + R(24), x + s - R(14), y + R(24), x + s - R(11), y + s - R(12), x + R(11), y + s - R(12), fill="#ffffff", outline="", tags=tg)
        cv.create_arc(x + R(19), y + R(11), x + s - R(19), y + R(33), start=0, extent=180, style="arc", outline="#ffffff", width=max(2, R(3)), tags=tg)
    elif name == "Help":
        rrect(cv, x, y, x + s, y + s, r, fill="#5e5ce6", outline="", tags=tg)
        cv.create_text(cx, cy, text="?", fill="#ffffff", tags=tg, font=("Helvetica", max(10, R(34)), "bold"))
    elif name == "Search":
        rrect(cv, x, y, x + s, y + s, r, fill="#0a84ff", outline="", tags=tg)
        cv.create_oval(cx - R(12), cy - R(14), cx + R(8), cy + R(6), outline="#ffffff", width=max(2, R(4)), tags=tg)
        cv.create_line(cx + R(6), cy + R(4), cx + R(15), cy + R(15), fill="#ffffff", width=max(2, R(4)), tags=tg)
    elif name == "Notifications":
        rrect(cv, x, y, x + s, y + s, r, fill="#ff453a", outline="", tags=tg)
        cv.create_arc(cx - R(12), cy - R(14), cx + R(12), cy + R(14), start=0, extent=180, fill="#ffffff", outline="", tags=tg)
        cv.create_rectangle(cx - R(12), cy, cx + R(12), cy + R(8), fill="#ffffff", outline="", tags=tg)
        cv.create_oval(cx - R(4), cy + R(8), cx + R(4), cy + R(15), fill="#ffffff", outline="", tags=tg)
    elif name == "Launcher":
        rrect(cv, x, y, x + s, y + s, r, fill="#3a3a40", outline="#6a6a72", tags=tg)
        colors = ("#ff453a", "#ff9f0a", "#ffd60a", "#30d158", "#64d2ff", "#0a84ff", "#bf5af2", "#ff375f", "#ffffff")
        for i in range(9):
            px, py = cx + (i % 3 - 1) * R(14), cy + (i // 3 - 1) * R(14)
            cv.create_oval(px - R(4.5), py - R(4.5), px + R(4.5), py + R(4.5), fill=colors[i], outline="", tags=tg)
    elif name in app.term.gui_apps:                               # a plugin's app
        spec = app.term.gui_apps[name]
        rrect(cv, x, y, x + s, y + s, r, fill=spec["color"], outline="", tags=tg)
        cv.create_text(cx, cy, text=spec["icon"], fill="#ffffff", tags=tg, font=("Helvetica", max(10, R(28)), "bold"))
        cv.create_rectangle(x + s - R(12), y + s - R(12), x + s - R(2), y + s - R(2), fill="#ffffff",
                            outline="", tags=tg)                    # small marker: this app comes from a plugin
    else:                                                          # TextEdit and anything else
        rrect(cv, x, y, x + s, y + s, r, fill="#f5f5f7", outline="#c8c8ce", tags=tg)
        for j in range(4):
            cv.create_line(x + R(12), y + R(15) + j * R(8), x + s - R(12) - (R(10) if j == 3 else 0),
                           y + R(15) + j * R(8), fill="#8e8e93", width=2, tags=tg)


class Dock(tk.Canvas):
    """The Dock: the Launcher (always first, cannot be removed), then the apps the user pinned, then apps that are
    open but not pinned. Drag an icon out to remove it, along the Dock to re-order, right-click for a menu."""
    ICON, PAD = 56, 12

    def __init__(self, app):
        super().__init__(app.root, width=self.PAD * 2 + self.ICON, height=self.ICON + self.PAD * 2 + 6,
                         highlightthickness=1)
        self.app = app
        self.tip = tk.Label(app.root, text="", padx=8, pady=3)
        self.drop_at = None
        self._press, self._ghost, self._dragging = None, None, False
        self.bind("<Motion>", self._motion)
        self.bind("<Leave>", lambda e: self.tip.place_forget())
        self.bind("<ButtonPress-1>", self._on_press)
        self.bind("<B1-Motion>", self._on_drag)
        self.bind("<ButtonRelease-1>", self._on_release)
        for seq in ("<ButtonPress-2>", "<ButtonPress-3>", "<Control-ButtonPress-1>"):
            self.bind(seq, self._on_context)
        self.redraw()

    def pinned(self):
        return [n for n in self.app.dock_pins if self.app.app_exists(n)]

    def names(self):
        pins = self.pinned()
        running = [n for n in self.app.all_app_names() if n not in pins and self.app.is_running(n)]
        return ["Launcher"] + pins + running

    def place_dock(self):
        self.place(relx=0.5, rely=1.0, y=-8, anchor="s")

    def slot_at(self, x):
        index = (x - self.PAD // 2) // (self.ICON + self.PAD)
        return index if 0 <= index < len(self.names()) else None

    def drop_index(self, x_root, y_root):
        """Where (as a boundary between slots) an icon dropped at this screen point would go, or None if the
        point is not over the Dock."""
        left, top = self.winfo_rootx(), self.winfo_rooty()
        if not (left - 24 <= x_root <= left + self.winfo_width() + 24 and top - 36 <= y_root <= top + self.winfo_height() + 12):
            return None
        i = int(round((x_root - left - self.PAD // 2) / float(self.ICON + self.PAD)))
        return max(1, min(len(self.names()), i))

    # ---- mouse
    def _motion(self, event):
        if self._press and self._dragging:
            return
        index = self.slot_at(event.x)
        if index is not None and event.y < self.ICON + self.PAD * 2:
            name = self.names()[index]
            c = CHROME[self.app.theme]
            self.tip.configure(text=name + (" (plugin)" if name in self.app.term.gui_apps else ""),
                               bg=c["panel"], fg=c["panel_fg"])
            x = self.winfo_x() + self.PAD + index * (self.ICON + self.PAD) + self.ICON // 2
            self.tip.place(x=x, y=self.winfo_y() - 6, anchor="s")
            self.tip.lift()
        else:
            self.tip.place_forget()

    def _on_press(self, event):
        index = self.slot_at(event.x)
        self._press = (self.names()[index], event.x_root, event.y_root) if index is not None else None
        self._dragging = False

    def _on_drag(self, event):
        if not self._press:
            return
        name, x0, y0 = self._press
        if not self._dragging:
            if abs(event.x_root - x0) + abs(event.y_root - y0) < 8:
                return
            if name == "Launcher":                     # it cannot be dragged, and a drag is not a click either
                self._press = None
                return
            self._dragging = True
            self.tip.place_forget()
            self._ghost = self.app.make_ghost(name)
        self.app.move_ghost(self._ghost, event.x_root, event.y_root)
        self.drop_at = self.drop_index(event.x_root, event.y_root)
        self.redraw()

    def _on_release(self, event):
        press, self._press = self._press, None
        if not press:
            return
        name = press[0]
        if not self._dragging:
            self.app.launch(name)
            return
        self._dragging = False
        self.app.drop_ghost(self._ghost)
        self._ghost = None
        index = self.drop_index(event.x_root, event.y_root)
        self.drop_at = None
        if index is not None:
            self.app.pin_app(name, max(0, index - 1))      # dropped on the Dock: pin / re-order
        else:
            self.app.unpin_app(name)                       # dragged away from the Dock: removed
        self.redraw()

    def _on_context(self, event):
        self._press = None
        index = self.slot_at(event.x)
        if index is None:
            return
        name = self.names()[index]
        items = [("Open", lambda n=name: self.app.launch(n)), None]
        if name == "Launcher":
            items.append(("Always in the Dock", lambda: None))
        elif name in self.app.dock_pins:
            items.append(("Remove from Dock", lambda n=name: self.app.unpin_app(n)))
        else:
            items.append(("Keep in Dock", lambda n=name: self.app.pin_app(n)))
        self.app.popup_at(event.x_root, event.y_root, items)

    # ---- drawing
    def redraw(self):
        c = CHROME[self.app.theme]
        names = self.names()
        pins = self.pinned()
        self.configure(bg=c["dock"], highlightbackground=c["border"],
                       width=len(names) * (self.ICON + self.PAD) + self.PAD)
        self.delete("all")
        slot = self.ICON + self.PAD
        for i, name in enumerate(names):
            x0 = self.PAD + i * slot
            y0 = self.PAD // 2 + 2
            tag = "dock-" + name
            draw_icon(self, self.app, name, x0, y0, self.ICON, tag)
            if self.app.is_running(name):
                cx = x0 + self.ICON // 2
                self.create_oval(cx - 3, self.ICON + self.PAD + 4, cx + 3, self.ICON + self.PAD + 10,
                                 fill=c["panel_fg"], outline="", tags=("dot", tag))
        for boundary in {1, len(pins) + 1} if len(names) > 1 else ():
            if 0 < boundary < len(names):
                x = self.PAD // 2 + boundary * slot
                self.create_line(x, 10, x, self.ICON + self.PAD, fill=c["border"], tags=("sep",))
        if self.drop_at is not None:
            x = self.PAD // 2 + self.drop_at * slot
            self.create_line(x, 6, x, self.ICON + self.PAD + 6, fill=c["accent"], width=3, tags=("drop",))


class LauncherOverlay(tk.Canvas):
    """The Launcher: every app on a dimmed full-screen backdrop. The icons fly out of the Dock icon when it
    opens. Type to search, click an app to open it, drag one onto the Dock to keep it there, Esc to close."""
    TILE_W, TILE_H, ICON = 132, 128, 76
    DIM = 0.62

    def __init__(self, app):
        super().__init__(app.root, highlightthickness=0, bd=0, bg="#101014")
        self.app = app
        self.alive, self.closing = True, False
        self.tiles, self.offset, self.min_offset = [], 0, 0
        self._job, self._start, self._t0 = None, (0, 0), 0.0
        self._press, self._ghost, self._dragging = None, None, False
        self.query = tk.StringVar(master=app.root)
        self.search = tk.Entry(self, textvariable=self.query, justify="center", relief="flat", width=26,
                               font=("Helvetica", 16), highlightthickness=1, bg="#2a2a30", fg="#ffffff",
                               insertbackground="#ffffff", highlightbackground="#55555c", highlightcolor="#0a84ff")
        self.place(x=0, y=MENU_H, relwidth=1, relheight=1, height=-MENU_H)
        self.update_idletasks()
        self.bind("<ButtonPress-1>", self._on_press)
        self.bind("<B1-Motion>", self._on_drag)
        self.bind("<ButtonRelease-1>", self._on_release)
        self.bind("<MouseWheel>", self._on_wheel)
        self.bind("<Escape>", lambda e: self.app.close_launcher())
        self.search.bind("<Escape>", lambda e: self.app.close_launcher())
        self.search.bind("<Return>", self._open_first)
        self.query.trace_add("write", lambda *a: self.layout(animate=False))
        self.layout(animate=True)

    # ---- layout
    def _size(self):
        w, h = self.winfo_width(), self.winfo_height()
        if w < 200 or h < 200:
            w, h = self.app.desk_size()
            h -= MENU_H
        return w, h

    def shown_names(self):
        q = self.query.get().strip().lower()
        return [n for n in self.app.launcher_apps() if q in n.lower()]

    def _set_dim(self, amount):
        c1, c2 = WALLPAPERS[self.app.wall_idx % len(WALLPAPERS)]
        for i in range(40):
            col = lerp_color(lerp_color(c1, c2, i / 39.0), "#000000", amount)
            self.itemconfigure("bd%d" % i, fill=col, outline=col)

    def _draw_backdrop(self, w, h):
        step = h / 40.0
        for i in range(40):
            self.create_rectangle(0, int(i * step), w, int((i + 1) * step) + 1, tags=("bd", "bd%d" % i))
        self.tag_lower("bd")

    def layout(self, animate=False):
        if self._job is not None:
            self.after_cancel(self._job)
            self._job = None
        self.delete("all")
        self.tiles = []
        w, h = self._size()
        self._draw_backdrop(w, h)
        self._set_dim(self.DIM)
        names = self.shown_names()
        cols = max(2, min(7, (w - 80) // self.TILE_W))
        used = max(1, min(cols, len(names)))
        rows = max(1, int(math.ceil(len(names) / float(cols))))
        x0 = (w - used * self.TILE_W) // 2
        top = max(110, (h - DOCK_RESERVE - rows * self.TILE_H) // 2 + 40)
        self.min_offset = min(0, h - DOCK_RESERVE - (top + rows * self.TILE_H))
        self.offset = max(self.min_offset, min(0, self.offset))
        for i, name in enumerate(names):
            r, q = divmod(i, cols)
            cx = x0 + q * self.TILE_W + self.TILE_W // 2
            cy = top + r * self.TILE_H + self.ICON // 2 + self.offset
            tag = "tile%d" % i
            draw_icon(self, self.app, name, cx - self.ICON // 2, cy - self.ICON // 2, self.ICON, tag)
            label = name if len(name) <= 16 else name[:15] + "…"
            self.create_text(cx, cy + self.ICON // 2 + 16, text=label, fill="#ffffff", font=("Helvetica", 12),
                             tags=(tag,))
            for item in self.find_withtag(tag):
                self.addtag_withtag("tg", item)
            self.tiles.append({"name": name, "tag": tag, "home": (cx, cy), "cur": (cx, cy), "shown": True})
        if not names:
            self.create_text(w // 2, h // 2, text="No apps match", fill="#c8c8ce", font=("Helvetica", 16))
        self.search.place(relx=0.5, y=36, anchor="n")
        self.search.lift()
        if animate and self.tiles:
            self._animate_open()
        else:
            self.search.focus_set()

    # ---- opening / closing animation: the icons burst out of the Dock icon
    def _dock_point(self):
        dock = self.app.dock
        try:
            x = dock.winfo_rootx() + dock.PAD + dock.ICON // 2 - self.winfo_rootx()
            y = dock.winfo_rooty() + dock.PAD + dock.ICON // 2 - self.winfo_rooty()
        except tk.TclError:
            x, y = self._size()[0] // 2, self._size()[1]
        return x, y

    def _animate_open(self):
        self._start = self._dock_point()
        sx, sy = self._start
        for t in self.tiles:
            for item in self.find_withtag(t["tag"]):
                self.itemconfigure(item, state="hidden")
            self.move(t["tag"], sx - t["home"][0], sy - t["home"][1])
            t["cur"], t["shown"] = (sx, sy), False
        self._set_dim(0)
        self._t0 = time.monotonic()
        self._frame()

    def _place_tile(self, t, e):
        sx, sy = self._start
        hx, hy = t["home"]
        tx, ty = sx + (hx - sx) * e, sy + (hy - sy) * e
        self.move(t["tag"], tx - t["cur"][0], ty - t["cur"][1])
        t["cur"] = (tx, ty)

    def _frame(self):
        self._job = None
        if not self.alive:
            return
        el = time.monotonic() - self._t0
        self._set_dim(self.DIM * min(1.0, el / 0.2))
        done = el >= 0.2
        for i, t in enumerate(self.tiles):
            p = (el - 0.02 - i * 0.014) / 0.34
            if p <= 0:
                done = False
                continue
            if not t["shown"]:
                for item in self.find_withtag(t["tag"]):
                    self.itemconfigure(item, state="normal")
                t["shown"] = True
            p = min(1.0, p)
            self._place_tile(t, 1 - (1 - p) ** 3)
            done = done and p >= 1.0
        if done:
            self.search.focus_set()
            return
        self._job = self.after(16, self._frame)

    def close(self, animate=True):
        if self.closing or not self.alive:
            return
        self.closing = True
        if self._job is not None:
            self.after_cancel(self._job)
            self._job = None
        if not animate or not self.tiles or self.offset != 0:
            self._finish_close()
            return
        self._start = self._dock_point()
        self._t0 = time.monotonic()
        self._close_frame()

    def _close_frame(self):
        self._job = None
        if not self.alive:
            return
        p = (time.monotonic() - self._t0) / 0.18
        if p >= 1.0:
            self._finish_close()
            return
        self._set_dim(self.DIM * (1 - p))
        for t in self.tiles:
            sx, sy = self._start
            hx, hy = t["home"]
            e = p ** 2
            tx, ty = hx + (sx - hx) * e, hy + (sy - hy) * e
            self.move(t["tag"], tx - t["cur"][0], ty - t["cur"][1])
            t["cur"] = (tx, ty)
        self._job = self.after(16, self._close_frame)

    def _finish_close(self):
        self.alive = False
        if self._job is not None:
            try:
                self.after_cancel(self._job)
            except tk.TclError:
                pass
        if self.app.launcher is self:
            self.app.launcher = None
        self.app.drop_ghost(self._ghost)
        self._ghost = None
        self.app.dock.drop_at = None
        self.destroy()
        self.app.dock.redraw()

    # ---- mouse: click opens, drag to the Dock pins, click on the backdrop closes
    def _tile_at(self, x, y):
        for item in reversed(self.find_overlapping(x, y, x, y)):
            for tag in self.gettags(item):
                if tag.startswith("tile"):
                    return int(tag[4:])
        return None

    def _on_press(self, event):
        index = self._tile_at(event.x, event.y)
        self._press = (index, event.x_root, event.y_root)
        self._dragging = False

    def _on_drag(self, event):
        if not self._press or self._press[0] is None:
            return
        index, x0, y0 = self._press
        if not self._dragging:
            if abs(event.x_root - x0) + abs(event.y_root - y0) < 8 or index >= len(self.tiles):
                return
            self._dragging = True
            self._ghost = self.app.make_ghost(self.tiles[index]["name"])
        self.app.move_ghost(self._ghost, event.x_root, event.y_root)
        self.app.dock.drop_at = self.app.dock.drop_index(event.x_root, event.y_root)
        self.app.dock.redraw()

    def _on_release(self, event):
        press, self._press = self._press, None
        if not press:
            return
        index, x0, y0 = press
        if self._dragging:
            self._dragging = False
            self.app.drop_ghost(self._ghost)
            self._ghost = None
            where = self.app.dock.drop_index(event.x_root, event.y_root)
            self.app.dock.drop_at = None
            if where is not None and index is not None and index < len(self.tiles):
                self.app.pin_app(self.tiles[index]["name"], max(0, where - 1))
            self.app.dock.redraw()
        elif index is not None and index < len(self.tiles):
            name = self.tiles[index]["name"]
            self.app.close_launcher(animate=False)
            self.app.launch(name)
        elif abs(event.x_root - x0) + abs(event.y_root - y0) < 6:
            self.app.close_launcher()

    def _on_wheel(self, event):
        if self.min_offset == 0:
            return
        step = 30 if abs(event.delta) < 10 else 4
        new = max(self.min_offset, min(0, self.offset + (step if event.delta > 0 else -step)))
        if new != self.offset:
            self.move("tg", 0, new - self.offset)
            for t in self.tiles:
                t["home"] = (t["home"][0], t["home"][1] + new - self.offset)
                t["cur"] = t["home"]
            self.offset = new

    def _open_first(self, event=None):
        names = self.shown_names()
        if names:
            self.app.close_launcher(animate=False)
            self.app.launch(names[0])


class DesktopIcons:
    """The files and folders of <home>/Desktop, drawn as icons on the wallpaper (top right, top to bottom, folders
    first). Double-click opens (folders in Files, pictures in Photos, the rest in TextEdit); right-click gives New
    File / New Folder / Rename / Delete. Files made elsewhere (the terminal, Files) show up within a second."""
    CELL_W, CELL_H, ICON, MAX_ICONS = 96, 98, 52, 120

    def __init__(self, app):
        self.app, self.cv = app, app.wall
        self.items, self.sel, self._stamp = [], None, None
        self._last_click = (None, 0.0)
        self.cv.bind("<ButtonPress-1>", self._click)
        for seq in ("<ButtonPress-2>", "<ButtonPress-3>", "<Control-ButtonPress-1>"):
            self.cv.bind(seq, self._context)

    # ---- the folder
    def folder(self):
        user = self.app.desktop_user
        if not user:
            return None
        path = os.path.join(self.app.term._user_home(user), core.DESKTOP_DIR)
        try:
            os.makedirs(path, exist_ok=True)
        except OSError:
            return None
        return path

    def _read(self):
        folder = self.folder()
        items = []
        if folder:
            try:
                with os.scandir(folder) as it:
                    for entry in it:
                        if entry.name.startswith(".") or entry.is_symlink():
                            continue
                        is_dir = entry.is_dir(follow_symlinks=False)
                        if is_dir or entry.is_file(follow_symlinks=False):
                            items.append({"name": entry.name, "dir": is_dir, "path": entry.path})
                        if len(items) >= self.MAX_ICONS:
                            break
            except OSError:
                pass
        items.sort(key=lambda i: (not i["dir"], i["name"].lower()))
        return items

    def poll(self):
        """Called every second: redraw only when the folder changed."""
        folder = self.folder()
        if not folder or not self.app.logged_in:
            return
        try:
            stamp = os.stat(folder).st_mtime_ns
        except OSError:
            return
        if stamp != self._stamp:
            self.refresh()

    def refresh(self, select=None):
        folder = self.folder()
        try:
            self._stamp = os.stat(folder).st_mtime_ns if folder else None
        except OSError:
            self._stamp = None
        self.items = self._read()
        if select is not None:
            self.sel = select
        elif self.sel not in [i["name"] for i in self.items]:
            self.sel = None
        self.draw()

    def clear(self):
        self.items, self.sel, self._stamp = [], None, None
        self.cv.delete("dicon")

    # ---- drawing
    def _slot(self, index, w, h):
        per_col = max(1, (h - MENU_H - DOCK_RESERVE) // self.CELL_H)
        col, row = divmod(index, per_col)
        return w - (col + 1) * self.CELL_W - 8, MENU_H + 10 + row * self.CELL_H

    def draw(self):
        cv = self.cv
        cv.delete("dicon")
        if not self.app.logged_in:
            return
        w, h = cv.winfo_width(), cv.winfo_height()
        if w < 200 or h < 200:
            w, h = self.app.desk_size()
        for i, item in enumerate(self.items):
            x, y = self._slot(i, w, h)
            tag = "di%d" % i
            tags = ("dicon", tag)
            if item["name"] == self.sel:
                rrect(cv, x + 2, y, x + self.CELL_W - 2, y + self.CELL_H - 4, 10, fill="#3478f6", outline="", tags=tags)
            self._icon(item, x + (self.CELL_W - self.ICON) // 2, y + 6, tags)
            label = item["name"] if len(item["name"]) <= 16 else item["name"][:7] + "…" + item["name"][-7:]
            cx, ty = x + self.CELL_W // 2, y + self.ICON + 22
            cv.create_text(cx + 1, ty + 1, text=label, fill="#000000", font=("Helvetica", 11), width=self.CELL_W - 8, tags=tags)
            cv.create_text(cx, ty, text=label, fill="#ffffff", font=("Helvetica", 11), width=self.CELL_W - 8, tags=tags)

    def _icon(self, item, x, y, tags):
        cv, s = self.cv, self.ICON
        ext = os.path.splitext(item["name"])[1].lower()
        if item["dir"]:
            cv.create_polygon(x, y + 12, x + 20, y + 12, x + 26, y + 18, x + s, y + 18, x + s, y + s - 6, x, y + s - 6,
                              fill="#5ac8fa", outline="", tags=tags)
            cv.create_rectangle(x, y + 22, x + s, y + s - 6, fill="#3a9fe8", outline="", tags=tags)
            return
        x0, x1 = x + 8, x + s - 8
        cv.create_polygon(x0, y, x1 - 12, y, x1, y + 12, x1, y + s - 2, x0, y + s - 2, fill="#ffffff", outline="#c8c8ce", tags=tags)
        cv.create_polygon(x1 - 12, y, x1, y + 12, x1 - 12, y + 12, fill="#e0e0e6", outline="#c8c8ce", tags=tags)
        if ext in WALLPAPER_EXTS:
            cv.create_rectangle(x0 + 4, y + 18, x1 - 4, y + s - 8, fill="#a6d4ff", outline="", tags=tags)
            cv.create_polygon(x0 + 4, y + s - 8, x0 + 16, y + 28, x0 + 26, y + s - 8, fill="#34a853", outline="", tags=tags)
            cv.create_oval(x1 - 16, y + 21, x1 - 8, y + 29, fill="#ffd60a", outline="", tags=tags)
        else:
            for k in range(4):
                cv.create_line(x0 + 5, y + 22 + k * 7, x1 - 5 - (8 if k == 3 else 0), y + 22 + k * 7, fill="#8e8e93", width=2, tags=tags)
            if ext:
                cv.create_text((x0 + x1) // 2, y + s - 10, text=ext[1:5].upper(), fill="#6e6e73", font=("Helvetica", 8, "bold"), tags=tags)

    # ---- mouse
    def _item_at(self, event):
        for item in reversed(self.cv.find_overlapping(event.x, event.y, event.x, event.y)):
            for tag in self.cv.gettags(item):
                if tag.startswith("di") and tag[2:].isdigit():
                    index = int(tag[2:])
                    if index < len(self.items):
                        return self.items[index]
        return None

    def _click(self, event):
        item = self._item_at(event)
        now = time.monotonic()
        name = item["name"] if item else None
        if item is not None and self._last_click[0] == name and now - self._last_click[1] < 0.45:
            self._last_click = (None, 0.0)
            self.open(item)
            return
        self._last_click = (name, now)
        if name != self.sel:
            self.sel = name
            self.draw()

    def _context(self, event):
        item = self._item_at(event)
        if item is not None:
            self.sel = item["name"]
            self.draw()
            items = [("Open", lambda i=item: self.open(i)), None,
                     ("Rename...", lambda i=item: self.rename(i)), ("Delete...", lambda i=item: self.delete(i))]
        else:
            items = [("New File...", self.new_file), ("New Folder...", self.new_folder), None,
                     ("Open Desktop Folder", self.open_folder), ("Next Wallpaper", self.app.next_wallpaper)]
        self.app.popup_at(event.x_root, event.y_root, items)

    # ---- actions (all stay inside <home>/Desktop: names are checked, no path separators)
    def open(self, item):
        if item["dir"]:
            self.open_folder(item["path"])
        elif os.path.splitext(item["name"])[1].lower() in WALLPAPER_EXTS:
            self.app.open_in_photos(item["path"])
        else:
            self.app.open_in_textedit(item["path"])

    def open_folder(self, path=None):
        self.app.launch("Files")
        for w in self.app.windows:
            if isinstance(w, FilesWindow):
                w.navigate(path or self.folder())
                break

    def _name(self, title, prompt, initial=""):
        name = self.app.ask_string(title, prompt, initial)
        if name is None:
            return None
        name = name.strip()
        if not valid_entry_name(name):
            self.app.alert(title, "That is not a valid name (no slashes, not '.' or '..').")
            return None
        return name

    def new_file(self):
        folder, name = self.folder(), self._name("New File", "File name:", "untitled.txt")
        if folder and name:
            try:
                with open(os.path.join(folder, name), "x"):
                    pass
            except FileExistsError:
                self.app.alert("New File", "'%s' already exists." % name)
            except OSError as e:
                self.app.alert("New File", e.strerror or "Could not create the file.")
            self.refresh(select=name)

    def new_folder(self):
        folder, name = self.folder(), self._name("New Folder", "Folder name:", "untitled folder")
        if folder and name:
            try:
                os.mkdir(os.path.join(folder, name))
            except FileExistsError:
                self.app.alert("New Folder", "'%s' already exists." % name)
            except OSError as e:
                self.app.alert("New Folder", e.strerror or "Could not create the folder.")
            self.refresh(select=name)

    def rename(self, item):
        folder, name = self.folder(), self._name("Rename", "New name:", item["name"])
        if not folder or not name or name == item["name"]:
            return
        target = os.path.join(folder, name)
        if os.path.exists(target):
            self.app.alert("Rename", "'%s' already exists." % name)
            return
        try:
            os.rename(item["path"], target)
        except OSError as e:
            self.app.alert("Rename", e.strerror or "Could not rename.")
        self.refresh(select=name)

    def delete(self, item):
        if not self.app.confirm("Delete", "Delete '%s'? This cannot be undone." % item["name"], "Delete"):
            return
        try:
            if item["dir"]:
                os.rmdir(item["path"])
            else:
                os.remove(item["path"])
        except OSError as e:
            self.app.alert("Delete", ("A folder must be empty first (use Files for the rest)." if item["dir"] else (e.strerror or "Could not delete.")))
        self.refresh()


# ---------------------------------------------------------------- the desktop
class DesktopApp:
    def __init__(self, root, theme="dark", fullscreen=True, terminal=None, session=False, launch=None):
        """terminal: the main.Terminal to put the desktop on top of (default: make a new one).
        session=True: that Terminal already has a logged-in user (the `gui` command), so there is no
        login screen and closing the desktop hands the session back to the text shell."""
        self.root = root
        self.embedded = bool(session)
        self.launch_on_start = launch if isinstance(launch, str) else None
        self.theme = theme
        self.fullscreen = False
        self.mod = "Command" if sys.platform == "darwin" else "Control"
        self.events = queue.Queue()      # worker -> GUI
        self.lines = queue.Queue()       # GUI -> worker (terminal input)
        self.requests = queue.Queue()    # GUI -> worker (login / register / quit)
        self.scripted = collections.deque()   # (prompt-substring, answer) pairs for input() calls
        self.closing = False
        self.ended = False
        self.logged_in = False
        self.windows = []                # creation / focus order, last = front
        self.active = None
        self.wall_idx = 0
        self.wall_file = None            # name of the user's own picture in their wallpapers folder (or None)
        self._wall_photo = None          # the prepared PhotoImage for wall_file
        self._wall_token = 0
        self.desktop_user = None         # who is logged in on this desktop (their prefs and wallpapers belong to them)
        self._thumbs = {}                # (path, stamp) -> PhotoImage for the Settings wallpaper grid
        self._thumb_asked = set()
        self._wall_job = None
        self._pump_id = None
        self._modal = None
        self.worker = None
        self.saved_io = None
        self.terminal_hint_shown = False
        self.windowed_size = (1280, 800)
        self._sessions = {}              # thread id -> ShellSession (temporary permission shells)
        self.temp_shell = None           # the one permission shell that may be open at a time

        root.title(APP_TITLE)
        root.minsize(760, 520)
        self.want_fullscreen = bool(fullscreen)
        self.fullscreen = self.want_fullscreen      # full screen is applied once the window is mapped
        root.geometry("%dx%d" % self.windowed_size)
        families = set(tkfont.families(root))
        family = next((f for f in ("Menlo", "SF Mono", "Consolas", "DejaVu Sans Mono",
                                   "Courier New") if f in families), "Courier")
        self.mono = tkfont.Font(root=root, family=family, size=13)
        self.mono_bold = tkfont.Font(root=root, family=family, size=13, weight="bold")

        self.term = GuiTerminal.attach(terminal if terminal is not None else core.Terminal(), self)
        _LANG["fn"] = lambda: self.term.lang
        self.wall_idx = self.term.config["default_wallpaper"] % len(WALLPAPERS)

        self.wall = tk.Canvas(root, highlightthickness=0)
        self.wall.place(x=0, y=0, relwidth=1, relheight=1)
        self.desktop_icons = DesktopIcons(self)
        self.menubar = tk.Frame(root, height=MENU_H)
        self.dock_pins, self.launcher = [], None          # the user's pinned apps (the Launcher is always first)
        self._pics, self._pic_waiting = {}, {}           # Photos: images made by the helper pool
        self._img_pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
        self.dock = Dock(self)
        self.term_win = TerminalWindow(self)
        self.windows.append(self.term_win)
        self.installer = None            # the Setup Assistant while the computer is not installed
        self.login = LoginScreen(self)
        self.term_win.view.show_prompt("", False, disabled=True)

        self.wall.bind("<Configure>", lambda e: self._schedule_wallpaper())
        root.bind("<Configure>", self._on_root_configure, add="+")
        root.bind_all("<ButtonPress-1>", self._global_click, add="+")
        root.bind_all(f"<{self.mod}-q>", lambda e: self.shut_down())
        root.bind_all(f"<{self.mod}-w>", lambda e: self._active_close())
        root.bind_all(f"<{self.mod}-l>", lambda e: self._active_clear())
        root.bind_all(f"<{self.mod}-equal>", lambda e: self.zoom(1))
        root.bind_all(f"<{self.mod}-plus>", lambda e: self.zoom(1))
        root.bind_all(f"<{self.mod}-minus>", lambda e: self.zoom(-1))
        root.bind("<Escape>", self._escape)
        root.bind("<F4>", lambda e: self.toggle_launcher())
        root.protocol("WM_DELETE_WINDOW", self.quit)
        root.report_callback_exception = self._report_callback_exception
        self.apply_theme()
        if not self.embedded:
            self.show_login()

    def _report_callback_exception(self, exc, val, tb):
        """An error in a Tk callback (often a plugin app's): show it in the Terminal, keep running."""
        text = "".join(traceback.format_exception(exc, val, tb))
        self.events.put(("out", "\n[desktop] error in a callback:\n" + text))

    # ---- sizes / geometry
    def desk_size(self):
        """Usable desktop size. Before the window is on screen Tk reports a placeholder
        (e.g. 200x200), so only trust winfo_* once it is mapped."""
        if self.root.winfo_ismapped():
            w, h = self.root.winfo_width(), self.root.winfo_height()
            if w >= 300 and h >= 300:
                return w, h
        if self.fullscreen:
            w, h = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
            if w >= 300 and h >= 300:
                return w, h
        return self.windowed_size

    def _on_root_configure(self, event):
        if event.widget is self.root:
            for win in list(self.windows):
                win.keep_in_desktop()

    def set_fullscreen(self, flag):
        """Ask for full screen. Tk may ignore the attribute (or not support it), so the
        result is verified later by _verify_fullscreen()."""
        self.fullscreen = bool(flag)
        try:
            self.root.attributes("-fullscreen", bool(flag))
        except tk.TclError:
            pass

    def _enter_fullscreen(self):
        if self.closing:
            return
        self.set_fullscreen(True)
        self.root.after(400, self._verify_fullscreen)

    def _verify_fullscreen(self):
        """If Tk did not really go full screen, size the window to the whole screen instead."""
        if self.closing or not self.fullscreen:
            return
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        if self.root.winfo_width() < sw * 0.9 or self.root.winfo_height() < sh * 0.9:
            self.root.geometry("%dx%d+0+0" % (sw, sh))

    def toggle_fullscreen(self):
        self.set_fullscreen(not self.fullscreen)
        if not self.fullscreen:
            self.root.geometry("%dx%d" % self.windowed_size)

    def _escape(self, event=None):
        if self.launcher is not None:
            self.close_launcher()
            return
        if self.fullscreen and self._modal is None:
            self.toggle_fullscreen()

    # ---- theme / wallpaper
    @property
    def chrome(self):
        return CHROME[self.theme]

    def apply_theme(self):
        c = CHROME[self.theme]
        self.root.configure(bg=c["panel"])
        self.menubar.configure(bg=c["menubar"])
        self.dock.redraw()
        for win in self.windows:
            win.apply_theme()
        self.draw_wallpaper(self.wall, *self.desk_size())
        self.login.redraw()
        self.rebuild_menubar()

    def set_theme(self, theme, save=True):
        self.theme = theme
        self.apply_theme()
        if save:
            self.save_user_prefs()

    # ---- per-user desktop preferences (theme + wallpaper), kept in the user's own home folder
    def prefs_path(self):
        return os.path.join(self.term._user_home(self.desktop_user), PREFS_FILE) if self.desktop_user else None

    def load_user_prefs(self):
        data = {}
        try:
            with open(self.prefs_path(), "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError, TypeError):
            pass
        if not isinstance(data, dict):
            data = {}
        theme = data.get("theme")
        if theme in ("dark", "light") and theme != self.theme:
            self.set_theme(theme, save=False)
        pins = data.get("dock")
        if isinstance(pins, list):
            clean = []
            for n in pins[:30]:
                if isinstance(n, str) and n != "Launcher" and core.APP_NAME_RE.match(n) and n not in clean:
                    clean.append(n)
            self.dock_pins = clean
        else:
            self.dock_pins = self.default_pins()
        wp = data.get("wallpaper") if isinstance(data.get("wallpaper"), dict) else {}
        index, name = wp.get("builtin"), wp.get("file")
        if isinstance(index, int) and not isinstance(index, bool) and 0 <= index < len(WALLPAPERS):
            self.wall_idx, self.wall_file, self._wall_photo = index, None, None
        elif isinstance(name, str):
            self.set_wallpaper_file(name, save=False, quiet=True)
        self.draw_wallpaper(self.wall, *self.desk_size())

    def save_user_prefs(self):
        path = self.prefs_path()
        if not path:
            return
        data = {"theme": self.theme, "dock": list(self.dock_pins),
                "wallpaper": {"file": self.wall_file} if self.wall_file else {"builtin": self.wall_idx}}
        try:
            with open(path + ".tmp", "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(path + ".tmp", path)
        except OSError:
            pass

    # ---- wallpapers: built-in gradients + the user's own pictures from <home>/wallpapers
    def wallpaper_dir(self):
        if not self.desktop_user:
            return None
        return os.path.join(self.term._user_home(self.desktop_user), core.WALLPAPER_DIR)

    def wallpaper_cache_dir(self):
        return os.path.join(self.term._user_home(self.desktop_user), WALLPAPER_CACHE) if self.desktop_user else None

    def wallpaper_files(self):
        """Names of the usable pictures in the user's wallpapers folder: plain files (no symlinks) with a picture
        extension, not bigger than config.cf's wallpaper_max_mb."""
        folder = self.wallpaper_dir()
        if not folder:
            return []
        limit = self.term.config["wallpaper_max_mb"] * 1024 * 1024
        names = []
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    name = entry.name
                    if (name.startswith(".") or len(name) > 80 or CTRL_RE.search(name)
                            or os.path.splitext(name)[1].lower() not in WALLPAPER_EXTS):
                        continue
                    try:
                        if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                            continue
                        if entry.stat(follow_symlinks=False).st_size > limit:
                            continue
                    except OSError:
                        continue
                    names.append(name)
        except OSError:
            return []
        return sorted(names, key=str.lower)[:MAX_WALLPAPER_FILES]

    def wallpaper_paths(self):
        """{name: real path} of the usable pictures. The real path must still be inside the wallpapers folder, so
        nothing can point the wallpaper at other files."""
        folder = self.wallpaper_dir()
        if not folder:
            return {}
        base = os.path.realpath(folder)
        paths = {}
        for name in self.wallpaper_files():
            path = os.path.realpath(os.path.join(folder, name))
            if path.startswith(base + os.sep):
                paths[name] = path
        return paths

    def wallpaper_path(self, name):
        return self.wallpaper_paths().get(name)

    def _bg(self, work, done):
        """Run work() on a helper thread; done(result) is called on the GUI thread afterwards."""
        def run():
            try:
                result = work()
            except Exception:
                result = None
            if not self.closing:
                self.events.put(("call", lambda: done(result)))
        threading.Thread(target=run, daemon=True).start()

    # ---- Photos: the user's pictures and the images made for them (helper pool, never the GUI thread)
    def photo_entry(self, path):
        """(relative name, real path) for one picture inside the user's home, or None."""
        if not self.desktop_user:
            return None
        home = os.path.realpath(self.term._user_home(self.desktop_user))
        real = os.path.realpath(path)
        limit = self.term.config["wallpaper_max_mb"] * 1024 * 1024
        try:
            st = os.stat(real)
        except OSError:
            return None
        if (not real.startswith(home + os.sep) or os.path.splitext(real)[1].lower() not in WALLPAPER_EXTS
                or not os.path.isfile(real) or st.st_size == 0 or st.st_size > limit or os.path.islink(path)):
            return None
        return os.path.relpath(real, home), real

    def photo_files(self):
        """[(relative name, real path)] of the pictures under the user's home. No hidden files or folders, no
        symlinks, nothing outside the home, at most 400. Runs on a helper thread."""
        if not self.desktop_user:
            return []
        home = os.path.realpath(self.term._user_home(self.desktop_user))
        found, scanned = [], 0
        for dirpath, dirs, files in os.walk(home, followlinks=False):
            depth = dirpath[len(home):].count(os.sep)
            dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in PHOTO_SKIP_DIRS and depth < 4
                             and not os.path.islink(os.path.join(dirpath, d)))
            for f in sorted(files):
                scanned += 1
                if scanned > 8000:
                    return found
                if f.startswith(".") or os.path.splitext(f)[1].lower() not in WALLPAPER_EXTS:
                    continue
                entry = self.photo_entry(os.path.join(dirpath, f))
                if entry:
                    found.append(entry)
                    if len(found) >= 400:
                        return found
        return found

    def picture_image(self, path, w, h, fit, callback):
        """callback(PhotoImage or None) on the GUI thread: the picture covering (thumbnail) or fitting (viewer) w x h."""
        try:
            st = os.stat(path)
        except OSError:
            callback(None)
            return
        key = (path, st.st_mtime_ns, st.st_size, w, h, fit)
        if key in self._pics:
            callback(self._pics[key])
            return
        if key in self._pic_waiting:
            self._pic_waiting[key].append(callback)
            return
        self._pic_waiting[key] = [callback]
        cache = os.path.join(self.term._user_home(self.desktop_user), PHOTOS_CACHE) if self.desktop_user else None

        def work():
            return prepare_picture(path, w, h, cache, fit=fit, keep=700) if cache else None

        def done(result):
            img = None
            if result:
                try:
                    img = tk.PhotoImage(file=result)
                    if img.width() > w * 2 or img.height() > h * 2:          # no sips: shrink a big PNG / GIF the plain way
                        k = max(1, int(max(img.width() / float(w), img.height() / float(h))))
                        img = img.subsample(k, k)
                except tk.TclError:
                    img = None
            if len(self._pics) > 700:
                self._pics.pop(next(iter(self._pics)))
            self._pics[key] = img
            for cb in self._pic_waiting.pop(key, []):
                try:
                    cb(img)
                except tk.TclError:
                    pass

        def run():
            try:
                result = work()
            except Exception:
                result = None
            if not self.closing:
                self.events.put(("call", lambda: done(result)))
        try:
            self._img_pool.submit(run)
        except RuntimeError:
            self._pic_waiting.pop(key, None)

    def open_in_photos(self, path):
        """Show one picture (a path inside the user's home) in Photos."""
        existing = [w for w in self.windows if isinstance(w, PhotosWindow)]
        if existing:
            existing[-1].show()
            existing[-1].open_path(path)
        else:
            self._new_window(PhotosWindow(self, start=path))

    def thumbnail(self, path):
        """The small preview of a picture (a path from wallpaper_paths), or None while a helper thread makes it."""
        try:
            st = os.stat(path)
        except OSError:
            return None
        key = (path, st.st_mtime_ns, st.st_size)
        if key in self._thumbs:
            return self._thumbs[key]
        if key in self._thumb_asked:
            return None
        self._thumb_asked.add(key)
        cache = self.wallpaper_cache_dir()

        def done(result):
            if result is None or self.closing:
                return
            try:
                img = tk.PhotoImage(file=result)
            except tk.TclError:
                return
            if img.width() > THUMB_W * 2:                    # no sips: shrink a big PNG / GIF the plain way
                k = max(1, img.width() // THUMB_W)
                img = img.subsample(k, k)
            self._thumbs[key] = img
            self.refresh_settings_wallpapers()
        self._bg(lambda: prepare_picture(path, THUMB_W, THUMB_H, cache), done)
        return None

    def set_wallpaper_file(self, name, save=True, quiet=False):
        """Use one of the user's own pictures. The picture is prepared on a helper thread; the old wallpaper
        stays until the new one is ready."""
        path = self.wallpaper_path(name)
        if path is None:
            if not quiet:
                self.alert("Wallpaper", "That picture is not in your wallpapers folder (or is too big).")
            return False
        self.wall_file = name
        self._wall_token += 1
        token = self._wall_token
        width, height = (min(v, 3840) for v in self.desk_size())
        cache = self.wallpaper_cache_dir()

        def done(result):
            if token != self._wall_token or self.closing:
                return
            img = None
            if result:
                try:
                    img = tk.PhotoImage(file=result)
                    k = min(img.width() // max(width, 1), img.height() // max(height, 1))
                    if k >= 2:                                # no sips: shrink a huge PNG / GIF the plain way
                        img = img.subsample(k, k)
                except tk.TclError:
                    img = None
            if img is None:
                self.wall_file = None
                self.alert("Wallpaper", "TerminalOS could not use that picture (%s)." % name)
            else:
                self._wall_photo = img
            self.draw_wallpaper(self.wall, *self.desk_size())
            self.login.redraw()
            self.refresh_settings_wallpapers()
        self._bg(lambda: prepare_picture(path, width, height, cache), done)
        if save:
            self.save_user_prefs()
        self.refresh_settings_wallpapers()
        return True

    def refresh_settings_wallpapers(self):
        for w in self.windows:
            if isinstance(w, SettingsWindow) and w.tab == "Appearance" and w.winfo_exists():
                w.draw_wall_grid()

    def open_wallpaper_folder(self, in_finder=False):
        folder = self.wallpaper_dir()
        if not folder:
            return
        os.makedirs(folder, exist_ok=True)
        if in_finder and sys.platform == "darwin":
            try:
                subprocess.Popen(["open", folder])
            except OSError:
                pass
            return
        self.launch("Files")
        for w in self.windows:
            if isinstance(w, FilesWindow):
                w.navigate(folder)
                break

    def draw_wallpaper(self, canvas, w, h):
        c1, c2 = WALLPAPERS[self.wall_idx % len(WALLPAPERS)]
        if self.theme == "light":
            c1, c2 = lerp_color(c1, "#ffffff", 0.35), lerp_color(c2, "#ffffff", 0.35)
        n = 48
        step = h / float(n)
        canvas.delete("wp")
        for i in range(n):
            col = lerp_color(c1, c2, i / float(n - 1))
            canvas.create_rectangle(0, int(i * step), w, int((i + 1) * step) + 1, fill=col,
                                    outline=col, tags="wp")
        if self.wall_file and self._wall_photo is not None:       # the user's own picture, centred (it is cropped to fit)
            canvas.create_image(w // 2, h // 2, image=self._wall_photo, tags="wp")
        canvas.tag_lower("wp")

    def _schedule_wallpaper(self):
        if self._wall_job is not None:
            self.root.after_cancel(self._wall_job)
        self._wall_job = self.root.after(80, self._redraw_wallpaper)

    def _redraw_wallpaper(self):
        self._wall_job = None
        if not self.closing:
            self.draw_wallpaper(self.wall, self.wall.winfo_width(), self.wall.winfo_height())
            self.desktop_icons.draw()

    def set_wallpaper(self, index):
        self.wall_idx = index % len(WALLPAPERS)
        self.wall_file, self._wall_photo = None, None
        self._wall_token += 1
        self.draw_wallpaper(self.wall, *self.desk_size())
        self.login.redraw()
        self.save_user_prefs()
        for w in self.windows:
            if isinstance(w, SettingsWindow):
                w.show_tab(w.tab)

    def next_wallpaper(self):
        """Cycle: the built-in ones, then the user's own pictures."""
        choices = [("b", i) for i in range(len(WALLPAPERS))] + [("f", n) for n in self.wallpaper_files()]
        current = ("f", self.wall_file) if self.wall_file else ("b", self.wall_idx % len(WALLPAPERS))
        position = choices.index(current) if current in choices else -1
        kind, value = choices[(position + 1) % len(choices)]
        if kind == "b":
            self.set_wallpaper(value)
        else:
            self.set_wallpaper_file(value)

    # ---- window management
    def raise_chrome(self):
        self.menubar.lift()
        tk.Misc.lift(self.dock)          # Dock is a Canvas: Canvas.lift would mean "raise an item"
        if self.dock.tip.winfo_ismapped():
            self.dock.tip.lift()
        if self._modal is not None:
            self._modal["panel"].lift()

    def activate(self, win):
        if win is not None and win in self.windows:
            self.windows.remove(win)
            self.windows.append(win)
            win.lift()
        previous, self.active = self.active, win
        if previous is not None and previous is not win and previous.winfo_exists():
            previous.draw_bar()
        if win is not None:
            win.draw_bar()
        self.raise_chrome()
        self.rebuild_menubar()
        self.dock.redraw()

    def window_hidden(self, win):
        if self.active is win:
            visible = [w for w in self.windows if w.shown]
            self.activate(visible[-1] if visible else None)
        else:
            self.rebuild_menubar()
        self.dock.redraw()

    def window_closed(self, win):
        if win in self.windows:
            self.windows.remove(win)
        if self.active is win:
            self.active = None
            visible = [w for w in self.windows if w.shown]
            self.activate(visible[-1] if visible else None)
        else:
            self.rebuild_menubar()
        self.dock.redraw()

    def _global_click(self, event):
        w = event.widget
        while w is not None:
            if isinstance(w, Window):
                if self.active is not w:
                    self.activate(w)
                return
            w = getattr(w, "master", None)

    def _active_close(self):
        if self.active is not None:
            self.active.close()

    def _active_clear(self):
        if self.active is self.term_win:
            self.term_win.view.clear()

    APP_CLASSES = {"Files": FilesWindow, "TextEdit": EditorWindow, "Browser": BrowserWindow,
                   "Settings": SettingsWindow, "Photos": PhotosWindow, "Messages": MessagesWindow,
                   "Marketplace": MarketplaceWindow, "Help": HelpWindow, "Search": SearchWindow, "Notifications": NotificationsWindow}

    # ---- Dock pins, Launcher
    def all_app_names(self):
        return list(core.DESKTOP_APPS) + sorted(n for n in self.term.gui_apps if self.term.app_enabled(n))

    launcher_apps = all_app_names

    def app_exists(self, name):
        return name in core.DESKTOP_APPS or (name in self.term.gui_apps and self.term.app_enabled(name))

    def default_pins(self):
        return [n for n in str(self.term.config.get("default_dock", "")).split(",") if n in core.DESKTOP_APPS]

    def pin_app(self, name, index=None):
        """Keep an app in the Dock (at `index` among the pinned apps). The Launcher is always there already."""
        if name == "Launcher" or not self.app_exists(name):
            return False
        pins = [n for n in self.dock_pins if n != name]
        index = len(pins) if index is None else max(0, min(int(index), len(pins)))
        pins.insert(index, name)
        self.dock_pins = pins
        self.save_user_prefs()
        self.dock.redraw()
        return True

    def unpin_app(self, name):
        if name in self.dock_pins:
            self.dock_pins = [n for n in self.dock_pins if n != name]
            self.save_user_prefs()
            self.dock.redraw()
            return True
        return False

    def toggle_launcher(self):
        if not self.logged_in or self.closing:
            return
        if self.launcher is not None:
            self.close_launcher()
        else:
            self.launcher = LauncherOverlay(self)
            self.raise_chrome()
            self.dock.redraw()

    def close_launcher(self, animate=True):
        if self.launcher is not None:
            self.launcher.close(animate)

    def make_ghost(self, name):
        """The icon that follows the pointer while an app is dragged."""
        ghost = tk.Canvas(self.root, width=Dock.ICON, height=Dock.ICON, highlightthickness=0,
                          bg=CHROME[self.theme]["dock"])
        draw_icon(ghost, self, name, 0, 0, Dock.ICON, "ghost")
        return ghost

    def move_ghost(self, ghost, x_root, y_root):
        if ghost is not None:
            ghost.place(x=x_root - self.root.winfo_rootx() - Dock.ICON // 2,
                        y=y_root - self.root.winfo_rooty() - Dock.ICON // 2)
            tk.Misc.lift(ghost)

    def drop_ghost(self, ghost):
        if ghost is not None:
            try:
                ghost.destroy()
            except tk.TclError:
                pass

    def popup_at(self, x_root, y_root, items):
        m = tk.Menu(self.root, tearoff=0)
        for item in items:
            if item is None:
                m.add_separator()
            else:
                m.add_command(label=item[0], command=item[1])
        try:
            m.tk_popup(x_root, y_root)
        finally:
            m.grab_release()

    def is_running(self, name):
        if name == "Launcher":
            return self.launcher is not None
        if name == "Terminal":
            return self.logged_in and self.term_win.shown
        if name in self.term.gui_apps:
            return any(isinstance(w, PluginWindow) and w.plugin_name == name for w in self.windows)
        return any(isinstance(w, self.APP_CLASSES[name]) for w in self.windows)

    def apps_changed(self):
        """The plugin app list changed (a plugin was flashed, or the user logged out)."""
        if self.closing:
            return
        names = {n for n in self.term.gui_apps if self.term.app_enabled(n)}
        for w in list(self.windows):
            if isinstance(w, PluginWindow) and w.plugin_name not in names:
                w.destroy_window()
        self.dock.redraw()
        if self.launcher is not None:
            self.launcher.layout(animate=False)

    def session_of_current_thread(self):
        return self._sessions.get(threading.get_ident())

    def run_in_temp_shell(self, owner, line, on_done=None):
        """A plugin app wants to run a command that may need the person's permission or input.
        Opens a temporary Terminal window; the person sees WHO asks and WHAT, and must answer y/n there
        before anything runs. The command then runs on a helper thread (not the GUI thread) so its
        questions (pm flash, installers, input()) are answered in that window. on_done(output, ok) is
        called later on the GUI thread. Returns True if the window was opened."""
        def finish(why):
            if on_done is not None:
                self.root.after(0, lambda: self._call_done(owner, on_done, why, False))
        line = re.sub(r"[\x00-\x1f\x7f]+", " ", str(line)).strip()[:200]
        try:
            tokens = shlex.split(line)
        except ValueError:
            tokens = []
        if not tokens:
            finish("empty or unreadable command")
            return False
        if tokens[0].lower() in TEMP_SHELL_DENIED:
            finish("'%s' cannot be run by a plugin app" % tokens[0].lower())
            return False
        if self.temp_shell is not None:
            finish("another permission window is still open")
            return False
        if not self.logged_in:
            finish("nobody is logged in")
            return False
        sess = ShellSession(owner, line, on_done)
        win = TempShellWindow(self, sess)
        sess.window, sess.view = win, win.view
        self.temp_shell = sess
        self._new_window(win)
        win.view.show_prompt("", False, disabled=True)
        threading.Thread(target=self._temp_shell_worker, args=(sess,), daemon=True).start()
        return True

    def _call_done(self, owner, on_done, output, ok):
        try:
            on_done(output, ok)
        except Exception:
            print("[app %s] on_done error:\n%s" % (owner, traceback.format_exc()), file=sys.stderr)

    def _temp_shell_worker(self, sess):
        """Helper thread of a permission shell: everything it prints / asks goes to sess's window."""
        self._sessions[threading.get_ident()] = sess
        ok = False
        try:
            if sess.interactive:
                print("TerminalOS: the plugin app '%s' asks to open a temporary shell for you." % sess.owner)
                if sess.reason:
                    print('It says: "%s"' % sess.reason)
                print()
                answer = input("Open it? (y/n): ")
            else:
                print("TerminalOS: the plugin app '%s' wants to run this for you:\n" % sess.owner)
                print("    " + sess.line + "\n")
                answer = input("Allow it? (y/n): ")
            if answer.strip().lower() in ("y", "yes") and sess.interactive:
                ok = self._interactive_shell(sess)
            elif answer.strip().lower() in ("y", "yes"):
                sess.recording = True
                try:
                    self.term.execute_command(sess.line)      # the person just approved this exact line
                finally:
                    sess.recording = False
                ok = True
                print("\n[finished]")
            else:
                print("Denied. Nothing was run.")
        except EOFError:
            print("\n[cancelled]")
        except BaseException:
            print("\n[error]\n" + traceback.format_exc(limit=3))
        finally:
            self._sessions.pop(threading.get_ident(), None)
            self.events.put(("tdone", sess, ok))

    def _interactive_shell(self, sess):
        """The person agreed to a temporary shell: a small read-eval loop on this helper thread. Only the
        PERSON types here; the app gets no output and no keystrokes, and never runs anything in it.
        The shell has its own current folder (swapped in around each command). Identity and privilege
        commands stay in the main Terminal. Returns True when it was opened."""
        term = self.term
        print("\nTemporary shell. You type here, as yourself: the app cannot see what you type or what")
        print("is printed, and cannot run anything in it. Never type your password for the app.")
        print("Type 'exit' (or close the window) when you are done.")
        if sess.suggest:
            print("\nThe app suggests:  %s\n(nothing is run for you: type it yourself if you want it)" % sess.suggest)
        sess.cwd = term.cwd
        main_user = term.current_user

        def swapped(fn):
            main_cwd = term.cwd
            term.cwd = sess.cwd
            try:
                return fn()
            finally:
                sess.cwd = term.cwd
                term.cwd = main_cwd

        while term.current_user == main_user and not self.closing:
            try:
                line = input("[temp] " + swapped(term.prompt))
            except (EOFError, KeyboardInterrupt):
                break
            line = line.strip()
            if not line:
                continue
            try:
                first = shlex.split(line)[0].lower()
            except (ValueError, IndexError):
                first = ""
            if first in ("exit", "quit"):
                break
            if first in TEMP_SHELL_DENIED:
                print("%s: not available in a temporary shell; use the main Terminal." % first)
                continue
            swapped(lambda: term.execute_command(line))        # typed by the person: not an automated command
        print("\n[shell closed]")
        return True

    def open_temp_shell(self, owner, reason="", on_done=None, suggest=""):
        """A plugin app asks for a temporary shell the PERSON can use (installers, set-up steps that need
        several commands or questions). Opens a small Terminal window that names the app and asks y/n before
        anything else; then it is a real shell, typed by the person only. on_done(output, ok) is called later
        on the GUI thread: ok is True if they allowed it, output is always empty (the app cannot read it).
        Returns True if the window was opened."""
        def finish(why):
            if on_done is not None:
                self.root.after(0, lambda: self._call_done(owner, on_done, why, False))
        if self.temp_shell is not None:
            finish("another permission window is still open")
            return False
        if not self.logged_in:
            finish("nobody is logged in")
            return False
        clean = lambda v, n: re.sub(r"[\x00-\x1f\x7f]+", " ", str(v or "")).strip()[:n]
        sess = ShellSession(owner, "", on_done, interactive=True, reason=clean(reason, 100), suggest=clean(suggest, 200))
        win = TempShellWindow(self, sess)
        sess.window, sess.view = win, win.view
        self.temp_shell = sess
        self._new_window(win)
        win.view.show_prompt("", False, disabled=True)
        threading.Thread(target=self._temp_shell_worker, args=(sess,), daemon=True).start()
        return True

    def _temp_shell_done(self, sess, ok):
        sess.finished = True
        if self.temp_shell is sess:
            self.temp_shell = None
        if sess.window is not None and sess.window.winfo_exists():
            sess.view.show_prompt("", False, disabled=True)
            sess.view.feed_output("\n(You can close this window.)\n")
        if sess.on_done is not None:
            self._call_done(sess.owner, sess.on_done, "".join(sess.text), ok)

    def run_command_from_gui(self, line):
        """For plugin GUI apps: run a non-interactive shell command, return its output."""
        try:
            tokens = [t.lower() for t in shlex.split(str(line))]
        except ValueError:
            tokens = []
        if len(tokens) >= 2 and tokens[0] == "pm" and tokens[1] in core.GATED_PM_SUBCOMMANDS:
            return ("(that needs the person's permission: use win.run_in_terminal(%r, on_done) "
                    "to ask them in a temporary Terminal window)\n" % str(line)[:60])
        try:
            return self.term.execute_automated(str(line), capture=True) or ""
        except EOFError:
            return ("(that command needs interactive input, which win.run cannot give it; use "
                    "win.run_in_terminal(command, on_done) to ask the person in a temporary Terminal window)\n")

    def launch_plugin_app(self, name):
        """A plugin asked (request_gui(launch=...)) for one of its apps to open; only registered plugin apps."""
        if self.logged_in and name in self.term.gui_apps and self.term.app_enabled(name):
            self.launch(name)

    def launch(self, name):
        if not self.logged_in:
            return
        if name == "Launcher":
            self.toggle_launcher()
            return
        self.close_launcher(animate=False)
        if name == "Terminal":
            self.term_win.show()
        elif name in self.term.gui_apps:
            existing = [w for w in self.windows if isinstance(w, PluginWindow) and w.plugin_name == name]
            if existing:
                existing[-1].show()
            else:
                self._new_window(PluginWindow(self, name))
        elif name in ("Files", "Browser", "Settings", "Photos", "Messages", "Marketplace", "Help", "Search", "Notifications"):
            cls = self.APP_CLASSES[name]
            existing = [w for w in self.windows if isinstance(w, cls)]
            if existing:
                existing[-1].show()
            else:
                self._new_window(cls(self))
        else:
            existing = [w for w in self.windows if isinstance(w, EditorWindow) and w.reply is None]
            if existing:
                existing[-1].show()
            else:
                self._new_window(EditorWindow(self))

    def _new_window(self, win):
        self.windows.append(win)
        win.apply_theme()
        win.show()
        return win

    def open_in_textedit(self, path):
        for w in self.windows:
            if isinstance(w, EditorWindow) and w.reply is None and w.path == path:
                w.show()
                return w
        try:
            if os.path.getsize(path) > MAX_EDIT_BYTES:
                self.alert("TextEdit", "That file is too large to edit here.")
                return None
            with open(path, "r", encoding="utf-8") as f:
                content = f.read()
        except (OSError, UnicodeDecodeError) as e:
            self.alert("TextEdit", f"Cannot open that file: {getattr(e, 'strerror', None) or 'not a text file'}.")
            return None
        return self._new_window(EditorWindow(self, path=path, content=content))

    def dirty_editors(self):
        return [w for w in self.windows if isinstance(w, EditorWindow) and w.is_dirty()]

    # ---- folder boundary shared with the terminal
    def boundary_root(self):
        user = self.term.current_user
        if user is None:
            return None
        try:
            base = self.term.home_root if user == "root" else self.term._user_home(user)
        except ValueError:
            return None
        return os.path.realpath(base)

    def resolve_in_home(self, rel):
        root = self.boundary_root()
        if not root:
            return None
        rel = (rel or "").strip()
        if not rel:
            return None
        if rel == "~":
            rel = "."
        elif rel.startswith("~/"):
            rel = rel[2:]
        path = os.path.realpath(os.path.join(root, rel))
        if not self.term._inside_boundary(path):
            self.alert("Access Denied", "That path is outside your home folder.")
            return None
        return path

    def save_transcript(self):
        rel = self.ask_string("Save Transcript", "File name (inside your home folder):",
                              "terminalos-transcript.txt")
        path = self.resolve_in_home(rel) if rel else None
        if not path:
            return
        body = self.term_win.view.transcript() + "\n"
        problem = self.term.storage_problem(path, len(body.encode("utf-8")))
        if problem:
            self.alert("Save Transcript", "Could not save: " + problem)
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(body)
        except OSError as e:
            self.alert("Save Transcript", f"Could not save: {e.strerror}")

    # ---- dialogs (in-app, so they also work in full screen)
    def dialog(self, title, message="", fields=(), buttons=("Cancel", "OK"), initial=(), delay=0):
        """`delay` seconds: the last (default) button shows a countdown and does nothing until it is over."""
        if self.closing:
            return buttons[0], [""] * len(fields)
        c = CHROME[self.theme]
        panel = tk.Frame(self.root, bg=c["panel"], highlightthickness=1,
                         highlightbackground=c["border"], padx=24, pady=20)
        tk.Label(panel, text=title, bg=c["panel"], fg=c["panel_fg"],
                 font=("Helvetica", 15, "bold")).pack(anchor="w")
        if message:
            tk.Label(panel, text=message, bg=c["panel"], fg=c["sub_fg"], wraplength=380,
                     justify="left", font=("Helvetica", 12)).pack(anchor="w", pady=(6, 0))
        result = tk.StringVar(master=self.root, value="")
        wait = [0]
        default = buttons[-1]
        cancel = buttons[0] if len(buttons) > 1 else buttons[-1]
        entries = []
        for i, (label, secret) in enumerate(fields):
            tk.Label(panel, text=label, bg=c["panel"], fg=c["sub_fg"],
                     font=("Helvetica", 11)).pack(anchor="w", pady=(12, 2))
            e = tk.Entry(panel, show=MASK_CHAR if secret else "", width=34, relief="flat",
                         bg=c["field"], fg=c["panel_fg"], insertbackground=c["panel_fg"],
                         highlightthickness=1, highlightbackground=c["border"],
                         highlightcolor=c["accent"], font=("Helvetica", 13))
            e.pack(anchor="w", ipady=4)
            if i < len(initial) and initial[i]:
                e.insert(0, initial[i])
                e.selection_range(0, "end")
            e.bind("<Return>", lambda ev: (result.set(default) if wait[0] <= 0 else None, "break")[1])
            e.bind("<Escape>", lambda ev: (result.set(cancel), "break")[1])
            entries.append(e)
        row = tk.Frame(panel, bg=c["panel"])
        row.pack(anchor="e", pady=(18, 0))
        widgets = {}
        for b in buttons:
            primary = (b == default)
            lab = tk.Label(row, text=b, padx=16, pady=5, cursor="hand2",
                           bg=c["accent"] if primary else c["btn"],
                           fg=c["accent_fg"] if primary else c["btn_fg"],
                           font=("Helvetica", 12, "bold" if primary else "normal"))
            lab.pack(side="left", padx=(8, 0))
            lab.bind("<Button-1>", lambda ev, b=b: (result.set(b) if not (b == default and wait[0] > 0) else None))
            widgets[b] = lab
        wait[0] = int(delay or 0)
        if wait[0] > 0:
            def tick():
                wait[0] -= 1
                try:
                    widgets[default].configure(text=default if wait[0] <= 0 else "%s (%d)" % (default, wait[0]))
                    if wait[0] > 0:
                        panel.after(1000, tick)
                except tk.TclError:
                    pass
            widgets[default].configure(text="%s (%d)" % (default, wait[0]))
            panel.after(1000, tick)
        panel.bind("<Return>", lambda ev: result.set(default) if wait[0] <= 0 else None)
        panel.bind("<Escape>", lambda ev: result.set(cancel))
        panel.place(relx=0.5, rely=0.4, anchor="center")
        panel.lift()
        self._modal = dict(panel=panel, result=result, cancel=cancel, entries=entries,
                           buttons=widgets)
        (entries[0] if entries else panel).focus_set()
        try:
            panel.grab_set()
        except tk.TclError:
            pass
        try:
            self.root.wait_variable(result)
        finally:
            values = [e.get() for e in entries]
            chosen = result.get() or cancel
            self._modal = None
            try:
                panel.grab_release()
            except tk.TclError:
                pass
            panel.destroy()
        return chosen, values

    def ask_string(self, title, prompt, initial=""):
        button, values = self.dialog(title, "", fields=[(prompt, False)],
                                     buttons=("Cancel", "OK"), initial=[initial])
        return values[0] if button == "OK" else None

    def confirm(self, title, message, ok_label="OK"):
        button, _ = self.dialog(title, message, buttons=("Cancel", ok_label))
        return button == ok_label

    def alert(self, title, message):
        self.dialog(title, message, buttons=("OK",))

    def choose(self, title, message, buttons):
        return self.dialog(title, message, buttons=buttons)[0]

    def about(self):
        self.alert("About TerminalOS",
                   "TerminalOS Desktop\n\nA multi-user terminal with a desktop, running the "
                   "terminal from main.py.\n\nPlugins and 'run' scripts execute inside this "
                   "program with full access to this computer; only load code you trust.")

    # ---- login / accounts
    def show_login(self):
        self.menubar.place_forget()
        self.dock.place_forget()
        self.dock.tip.place_forget()
        for win in self.windows:
            win.place_forget()
        self.login.show()
        if self.needs_install():
            self.show_installer()

    # ---- first run: the installer, "Try TerminalOS" (live session), recovery
    def needs_install(self):
        return not self.embedded and not self.closing and not self.term.users and not self.term.live

    def show_installer(self):
        if self.installer is not None and self.installer.winfo_exists():
            self.installer.lift()
            return
        try:
            module = core._load_installer_layer()
        except ImportError:
            return                                     # no installer next to main.py: the old login screen is used
        self.installer = InstallerOverlay(self, module)

    def installer_done(self, account):
        if self.installer is not None:
            self.installer.destroy()
            self.installer = None
        self.login.refresh(select=account)
        self.login.show()

    def start_live(self):
        """'Try TerminalOS': a temporary guest world; leaving it (logout) deletes it and shows the installer again."""
        ok, message = self.term.enter_live_mode()
        if not ok:
            self.alert("Try TerminalOS", message)
            return
        if self.installer is not None:
            self.installer.destroy()
            self.installer = None
        self.login.refresh(select="guest")
        self.login.busy = True
        self.login.redraw()
        self.requests.put(("login", "guest", "guest"))

    def recovery_dialog(self):
        """The login screen's Boot Guard warning: look at it, read the log, or re-trust the files as an administrator."""
        term = self.term
        while term.boot_alerts and not self.closing:
            text = "\n".join("\u2022 " + a for a in term.boot_alerts[:5])
            button, _ = self.dialog("Recovery", "Boot Guard found something wrong:\n" + text, buttons=("Close", "Boot Log", "Re-seal..."))
            if button == "Boot Log":
                try:
                    with open(term.boot_log_path, "r", encoding="utf-8") as f:
                        lines = "\n".join(f.read().splitlines()[-14:])
                except OSError:
                    lines = "(the boot log is empty)"
                self.alert("Boot log", lines or "(empty)")
            elif button == "Re-seal...":
                b, vals = self.dialog("Re-seal", "An administrator must confirm that the files are as they should be.",
                                      fields=[("Administrator", False), ("Password", True)], buttons=("Cancel", "Re-seal"))
                if b != "Re-seal":
                    continue
                ok, message = term.verify_password(vals[0].strip(), vals[1])
                if not ok or not term.is_admin(vals[0].strip()):
                    self.alert("Re-seal", message if message and "Too many" in message else "Authentication failed.")
                elif term.boot_seal(vals[0].strip()):
                    self.alert("Re-seal", "The current files are now the trusted baseline.")
                    self.login.redraw()
                    return
                else:
                    self.alert("Re-seal", "Could not write the seal.")
            else:
                return

    def new_user_dialog(self):
        if self.login.busy:
            return
        message = "Choose a username (letters and digits) and a password."
        if not self.term.users:
            message += " This is the first account, so it will be the administrator."
        while True:
            button, values = self.dialog("New User", message, fields=[
                ("Username", False), ("Password", True), ("Confirm password", True)],
                buttons=("Cancel", "Create"))
            if button != "Create":
                return
            name, pw, pw2 = values
            if pw != pw2:
                message = "The passwords do not match. Try again."
                continue
            break
        self.login.busy = True
        self.login.error = ""
        self.login.redraw()
        self.login.canvas.create_text(
            self.login.canvas.winfo_width() // 2, self.login.canvas.winfo_height() - 90,
            text="Creating account... this can take a minute.", fill="#ffffff",
            font=("Helvetica", 13))
        self.requests.put(("register", name.strip(), pw))

    def reauth(self, what):
        """Ask the logged-in user for their OWN password again before a sensitive change.
        (root has no password of its own, so root just confirms.)"""
        term = self.term
        user = term.current_user
        if user is None:
            return False
        if user == "root":
            return self.confirm(what, "You are logged in as root. Continue?", "Continue")
        button, values = self.dialog(what, "Enter the password for %s to continue." % user,
                                     fields=[("Password", True)], buttons=("Cancel", "Continue"))
        if button != "Continue":
            return False
        ok, message = term.verify_password(user, values[0])
        if not ok:
            self.alert(what, message or "Authentication failed.")
            return False
        if term.totp_enabled(user):
            button, codes = self.dialog(what, "Enter the 6-digit code from your authenticator app.", fields=[("Code", False)], buttons=("Cancel", "Continue"))
            if button != "Continue":
                return False
            ok, message = term.totp_check(user, codes[0])
            if not ok:
                self.alert(what, message)
        return ok

    def switch_to_root(self):
        """Administrators: log in as root with their own password (no RAM key). The password is
        checked by the same `root` command as in the terminal; it is queued for exactly that prompt."""
        term, view = self.term, self.term_win.view
        user = term.current_user
        if not self.logged_in or user is None or user == "root":
            return
        if not term.is_admin(user):
            self.alert("Administrator required", "Only administrators can log in as root.")
            return
        if view.pending is None or not view.pending[0].rstrip().endswith("$"):
            self.alert("Terminal busy", "Finish what the Terminal is doing first, then try again.")
            return
        button, values = self.dialog("Switch to Root", "Enter the password for %s to log in as root." % user,
                                     fields=[("Password", True)], buttons=("Cancel", "Switch"))
        if button != "Switch":
            return
        self.scripted.clear()
        self.scripted.append(("password", values[0]))
        self.root.after(5000, self.scripted.clear)          # never leave a password queued
        self.term_win.show()
        view.inject("root")

    def request_logout(self):
        if not self.logged_in:
            return
        user = self.term.current_user or ""
        extra = ""
        if self.dirty_editors():
            extra = "\n\nTextEdit has unsaved changes that will be lost."
        if self.confirm("Log Out", f"Log out {user}?{extra}", "Log Out"):
            self.force_logout()

    def force_logout(self):
        self.term.running = False
        for _ in range(2):
            self.lines.put(_EOF)

    def shut_down(self):
        if self.closing:
            return
        extra = ""
        if self.dirty_editors():
            extra = "\n\nTextEdit has unsaved changes that will be lost."
        text = ("Close the desktop and go back to the text terminal?" if self.embedded
                else "Shut down TerminalOS?")
        if self.confirm("Shut Down", f"{text}{extra}", "Shut Down"):
            self.quit()

    # ---- menu bar
    def apple_menu(self):
        user = self.term.current_user
        items = [("About TerminalOS", self.about), ("Launcher", self.toggle_launcher),
                 ("Settings...", lambda: self.launch("Settings")), None,
                 ("Dark Appearance", lambda: self.set_theme("dark")),
                 ("Light Appearance", lambda: self.set_theme("light")),
                 ("Next Wallpaper", self.next_wallpaper),
                 ("Exit Full Screen" if self.fullscreen else "Enter Full Screen",
                  self.toggle_fullscreen), None]
        if self.logged_in:
            if user != "root" and self.term.is_admin(user):
                items.append(("Switch to Root...", self.switch_to_root))
                items.append(None)
            items.append((f"Log Out {user}...", self.request_logout))
        items.append(("Shut Down...", self.shut_down))
        return items

    def window_menu(self):
        items = []
        for w in self.windows:
            if w.shown or w is self.term_win:
                items.append((w.title_text, lambda w=w: w.show()))
        if self.active is not None:
            items = [("Zoom", self.active.toggle_zoom), ("Minimize", self.active.hide),
                     None] + items
        return items

    def rebuild_menubar(self):
        c = CHROME[self.theme]
        self.menubar.configure(bg=c["menubar"])
        for w in self.menubar.winfo_children():
            w.destroy()

        def add(text, items_fn, bold=False, side="left"):
            lab = tk.Label(self.menubar, text=text, bg=c["menubar"], fg=c["menu_fg"], padx=10,
                           font=("Helvetica", 13, "bold" if bold else "normal"))
            lab.pack(side=side, fill="y")
            if items_fn is not None:
                lab.bind("<Button-1>", lambda e, lab=lab, fn=items_fn: self.post_menu(lab, fn()))
            return lab

        self.apple_label = add(APPLE_ICON, self.apple_menu, bold=True)
        if self.logged_in and self.active is not None:
            add(self.active.app_name, None, bold=True)
            for title, items in self.active.menus():
                add(title, lambda items=items: items)
        else:
            add("TerminalOS", None, bold=True)
        if self.logged_in:
            add("Window", self.window_menu)
        self.clock_label = add(time.strftime("%a %d %b  %H:%M"), None, side="right")
        self.user_label = add(self._user_text(), None, side="right")

    def _sync_user_label(self):
        if self.logged_in and self.menubar.winfo_ismapped() and hasattr(self, "user_label"):
            self.user_label.configure(text=self._user_text())

    def _user_text(self):
        user = self.term.current_user or ""
        tag = " (admin)" if user and user != "root" and self.term.is_admin(user) else ""
        if self.term.live:
            tag += " \u2014 live session"
        return "\u25cf " + user + tag

    def post_menu(self, widget, items):
        m = tk.Menu(self.root, tearoff=0)
        for item in items:
            if item is None:
                m.add_separator()
            else:
                m.add_command(label=item[0], command=item[1])
        try:
            m.tk_popup(widget.winfo_rootx(), widget.winfo_rooty() + widget.winfo_height())
        finally:
            m.grab_release()

    def tick(self):
        if self.closing:
            return
        if self.menubar.winfo_ismapped():
            self.clock_label.configure(text=time.strftime("%a %d %b  %H:%M"))
            self.user_label.configure(text=self._user_text())
        self.login.tick()
        if self.logged_in:
            self.desktop_icons.poll()
        for w in list(self.windows):
            if isinstance(w, SettingsWindow):
                w.sync()
        self.root.after(1000, self.tick)

    def zoom(self, step):
        size = max(8, min(40, int(self.mono.cget("size")) + step))
        self.mono.configure(size=size)
        self.mono_bold.configure(size=size)
        return "break"

    # ---- worker -> GUI events
    def _pump(self):
        # Schedule the next round FIRST: an error in one event (or a dialog that waits inside _handle) must
        # never stop the desktop from showing the shell's output again. That was how it could freeze for good.
        if not self.closing:
            self._pump_id = self.root.after(POLL_MS, self._pump)
        buf = []

        def flush():
            if buf:
                text = "".join(buf)
                del buf[:]
                try:
                    self.term_win.view.feed_output(text)
                except Exception:
                    self._report_callback_exception(*sys.exc_info())

        for _ in range(500):
            try:
                ev = self.events.get_nowait()
            except queue.Empty:
                break
            if ev[0] == "out":
                buf.append(ev[1])
                continue
            flush()
            try:
                self._handle(ev)
            except Exception:
                self._report_callback_exception(*sys.exc_info())
        flush()

    def _handle(self, ev):
        kind = ev[0]
        view = self.term_win.view
        if kind == "prompt":
            view.show_prompt(ev[1], ev[2])
            self._sync_user_label()                # e.g. right after `root`: show the new user at once
            if not self.term_win.shown and self.logged_in and not ev[1].rstrip().endswith("$"):
                self.term_win.show()          # a program is asking for input: bring the Terminal forward
        elif kind == "tout":
            sess = ev[1]
            if sess.window is not None and sess.window.winfo_exists():
                sess.view.feed_output(ev[2])
        elif kind == "tprompt":
            sess = ev[1]
            if sess.window is not None and sess.window.winfo_exists():
                sess.view.show_prompt(ev[2], ev[3])
                if not sess.window.shown:
                    sess.window.show()
                else:
                    self.activate(sess.window)
        elif kind == "tdone":
            self._temp_shell_done(ev[1], ev[2])
        elif kind == "clear":
            view.clear()
        elif kind == "call":
            ev[1]()                              # callback queued by a helper thread (e.g. the Browser)
        elif kind == "edit":
            win = EditorWindow(self, path=ev[1], content=ev[2], reply=ev[3])
            self._new_window(win)
        elif kind == "confirm_discard":
            ok = True
            if self.dirty_editors():
                ok = self.confirm("Unsaved changes",
                                  "TextEdit has unsaved changes that will be lost. Continue?",
                                  "Discard")
            ev[1].put(ok)
        elif kind == "login_result":
            if ev[1]:
                self._login_ok(ev[3])
            else:
                self.login.failed(ev[2])
        elif kind == "register_result":
            self.login.busy = False
            self.login.refresh(select=ev[2] if ev[1] else None)
            self.login.error = "" if ev[1] else ev[3]
            if ev[1]:
                self.login.error = "Account created. Enter the password to log in."
            self.login.redraw()
        elif kind == "logged_out":
            self._logged_out()
        elif kind == "ended":
            self.ended = True
            self.root.after(300, self.quit)

    def _login_ok(self, user=None):
        self.logged_in = True
        self.desktop_user = user or self.term.current_user
        self.load_user_prefs()                      # this user's appearance and wallpaper
        self.login.hide()
        self.menubar.place(x=0, y=0, relwidth=1, height=MENU_H)
        self.dock.place_dock()
        self.desktop_icons.refresh()
        self.term_win.view.clear()
        self.term_win.show()
        self.raise_chrome()
        self.rebuild_menubar()
        self.dock.redraw()

    def _logged_out(self):
        if self.term.live:
            self.term.leave_live_mode()                   # the temporary guest world is deleted
        self.close_launcher(animate=False)
        self.logged_in = False
        self.desktop_user = None
        self.dock_pins = []
        self._pics.clear()
        self.desktop_icons.clear()
        self.wall_idx = self.term.config["default_wallpaper"] % len(WALLPAPERS)
        self.wall_file, self._wall_photo = None, None
        self._wall_token += 1
        self.draw_wallpaper(self.wall, *self.desk_size())
        for win in list(self.windows):
            if win is not self.term_win:
                win.destroy_window()
        self.term_win.hide()
        self.term_win.view.clear()
        self.term_win.view.show_prompt("", False, disabled=True)
        self.active = None
        self.show_login()
        self.rebuild_menubar()

    def confirm_discard_from_worker(self):
        if on_gui_thread():                      # called by a GUI app: ask right here
            return (not self.dirty_editors()) or self.confirm(
                "Unsaved changes", "TextEdit has unsaved changes that will be lost. Continue?", "Discard")
        reply = queue.Queue()
        self.events.put(("confirm_discard", reply))
        while True:
            try:
                return reply.get(timeout=0.2)
            except queue.Empty:
                if self.closing:
                    return True

    # ---- worker thread side
    def read_line(self, prompt=""):
        """Called from the worker thread (input() and sys.__stdin__.readline())."""
        if self.closing or on_gui_thread():
            raise EOFError                       # GUI code must never wait for the shell's input
        prompt = "" if prompt is None else str(prompt)
        sess = self.session_of_current_thread()
        if sess is not None:                     # a temporary permission shell: its own window and input
            self.events.put(("tprompt", sess, prompt, "password" in prompt.lower()))
            item = sess.lines.get()
            if item is _EOF or self.closing:
                raise EOFError
            return item
        if self.scripted and self.scripted[0][0] in prompt.lower():
            return self.scripted.popleft()[1]     # only answers the prompt it was queued for
        self.events.put(("prompt", prompt, "password" in prompt.lower()))
        item = self.lines.get()
        if item is _EOF or self.closing:
            raise EOFError
        return item

    def _drain_lines(self):
        try:
            while True:
                self.lines.get_nowait()
        except queue.Empty:
            pass

    def _capture(self, fn, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            result = fn(*args)
        return result, buf.getvalue().strip()

    def _do_login(self, name, password):
        term = self.term
        ok, message = self._capture(term._check_login, name, password)
        if not ok:
            self.events.put(("login_result", False, message))
            return
        self.events.put(("login_result", True, "", name))
        try:
            term._enter_user(name)           # restores this user's pinned plugins (visible in Terminal)
            term.run_loop()
        except (EOFError, SystemExit):
            pass
        finally:
            term._clear_plugin_commands()
            term.current_user = None
            term.hostname = term.system_name
            term.cwd = term.home_root
            self._drain_lines()
            self.events.put(("logged_out",))

    def _do_register(self, name, password):
        self.scripted.clear()
        self.scripted.extend([("username", name), ("password", password)])
        try:
            ok, message = self._capture(self.term.register)
        finally:
            self.scripted.clear()
        lines = [ln for ln in message.splitlines() if ln.strip()]
        reason = next((ln for ln in lines if "Invalid" in ln or "exists" in ln or "empty" in ln),
                      lines[-1] if lines else "Could not create the account.")
        self.events.put(("register_result", bool(ok), name, reason))

    def _do_session(self):
        """Embedded start (`gui` command): the user is already logged in; run the shell for them here.
        logout / exit end the whole session (running becomes False); closing the desktop leaves it running."""
        while not self.closing:
            try:
                self.term.run_loop()
                break
            except (EOFError, SystemExit):
                break
            except Exception:                    # never let the shell thread die: the desktop would look frozen
                self.events.put(("out", "\n[shell error, carrying on]\n" + traceback.format_exc(limit=4)))

    def _run_worker(self):
        try:
            if self.embedded:
                self._do_session()
            while not self.closing and not self.embedded:
                req = self.requests.get()
                if req[0] == "quit":
                    break
                try:
                    if req[0] == "login":
                        self._do_login(req[1], req[2])
                    elif req[0] == "register":
                        self._do_register(req[1], req[2])
                except Exception:                # one bad request must not end the worker (that froze the login screen)
                    self.events.put(("out", "\n[internal error]\n" + traceback.format_exc(limit=4)))
                    if req[0] == "register":
                        self.events.put(("register_result", False, req[1], "Internal error, see the Terminal."))
        except BaseException:
            self.events.put(("out", "\n" + traceback.format_exc()))
        self.events.put(("ended",))

    # ---- lifecycle
    def start(self):
        stream = GuiStream(self)
        self.saved_io = (sys.stdout, sys.stderr, sys.__stdout__, sys.__stderr__,
                         sys.__stdin__, builtins.input)
        sys.stdout = sys.stderr = sys.__stdout__ = sys.__stderr__ = sys.__stdin__ = stream
        builtins.input = lambda prompt="": self.read_line(prompt)
        self._pump_id = self.root.after(POLL_MS, self._pump)
        self.root.after(1000, self.tick)
        if self.embedded:
            self._login_ok()                 # already authenticated by the text session: straight to the desktop
            if self.launch_on_start:
                self.root.after(500, lambda: self.launch_plugin_app(self.launch_on_start))
        self.worker = threading.Thread(target=self._run_worker, daemon=True)
        self.worker.start()
        if not self.embedded:
            self.login.pw.focus_set()
            if self.needs_install():
                self.root.after(150, self.show_installer)
        if self.want_fullscreen:
            self.root.after(250, self._enter_fullscreen)

    def quit(self):
        if self.closing:
            return
        self.closing = True
        if self._modal is not None:
            self._modal["result"].set(self._modal["cancel"])
        if self._pump_id is not None:
            try:
                self.root.after_cancel(self._pump_id)
            except tk.TclError:
                pass
        self.requests.put(("quit",))
        self._img_pool.shutdown(wait=False, cancel_futures=True)
        try:                                 # cancel every pending timer so none fires after the window is gone
            for ident in self.root.tk.splitlist(self.root.tk.call("after", "info")):
                self.root.after_cancel(ident)
        except tk.TclError:
            pass
        for _ in range(3):
            self.lines.put(_EOF)             # unblock any pending input()
        for sess in list(self._sessions.values()):
            for _ in range(3):
                sess.lines.put(_EOF)
        if self.saved_io:
            (sys.stdout, sys.stderr, sys.__stdout__, sys.__stderr__,
             sys.__stdin__, builtins.input) = self.saved_io
            self.saved_io = None
        try:
            self.root.destroy()
        except tk.TclError:
            pass
        if self.term.live:
            self.term.leave_live_mode()      # never leave a temporary guest world behind
        if isinstance(self.term, GuiTerminal):
            self.term.detach()               # give the Terminal back to main.py exactly as the text shell had it


def run_desktop(term, windowed=False, light=False, session=False, launch=None):
    """Entry point used by main.py: show the desktop on top of the Terminal `term`.
    Returns when the desktop closes. Must run on the main thread (Tk needs it on macOS)."""
    root = tk.Tk()
    app = DesktopApp(root, theme="light" if light else "dark", fullscreen=not windowed,
                     terminal=term, session=session, launch=launch)
    app.start()
    root.mainloop()
    if app.worker is not None:
        app.worker.join(2.0)                 # let the desktop's shell loop finish before the text shell resumes
    return app
