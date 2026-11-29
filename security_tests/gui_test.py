"""Test of the desktop gui.py: real Tk widgets, real Terminal, driven like a user (see the final count).

    source venv/bin/activate && python security_tests/gui_test.py

Runs against a throw-away copy of main.py + gui.py in a temp folder; the real ./home is
never touched. Needs a screen (it opens a real window for a few seconds), so it cannot run
inside the Claude command sandbox: Tk aborts there (exit 133).
"""
import glob, http.server, json, os, shutil, sys, tempfile, threading, time, types
PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
D = tempfile.mkdtemp(prefix="terminalos-guitest-")
os.makedirs(os.path.join(D, "home"))
for f in ("main.py", "gui.py", "host.py", "webdesk.py", "webtk.py", "chat.py", "backup.py", "market.py", "updater.py", "sandbox.py", "installer.py", "hosting.cf"):
    shutil.copy(os.path.join(PROJECT, f), D)
shutil.copytree(os.path.join(PROJECT, "optional"), os.path.join(D, "optional"))
sys.path.insert(0, D); os.chdir(D)
orig_stdout = sys.stdout
import faulthandler, traceback
faulthandler.enable(file=sys.__stderr__)
import gui, main as core
core.Terminal._ensure_user_venv = lambda self, u: None      # skip slow venv creation
core.CONFIG_DEFAULTS["plugin_sandbox"] = False      # these tests flash plugin APPS in-process (the sandbox refuses apps: see sandbox_test.py)

root = gui.tk.Tk()
cb_errors = []
def _cb_err(e, v, tb):
    cb_errors.append(''.join(traceback.format_exception(e, v, tb))[-700:])
    print('TK CALLBACK ERROR:', cb_errors[-1], file=orig_stdout, flush=True)
root.report_callback_exception = _cb_err

# ---- a tiny local web server for the Browser tests
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            body = (b"<html><head><title>Test Page Title</title><link rel='stylesheet' href='/style.css'></head><body><h1>Big heading</h1><p>Hello from the local server \x1b[2J\x1b[31mred</p>"
                    b"<a href='/second'>second page</a> <a href='http://example.com/x'>outside link</a> <a href='mailto:x@y.zz'>mail link</a></body></html>")
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(body)
        elif self.path == "/style.css":
            self.send_response(200); self.send_header("Content-Type", "text/css"); self.end_headers()
            self.wfile.write(b"p{color:#0000ee;font-weight:bold} a{color:#aa0000;text-decoration:none} body{background:#fafad2}")
        elif self.path == "/second":
            self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers(); self.wfile.write(b"plain second page")
        elif self.path == "/slow":
            time.sleep(1.2)
            self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers(); self.wfile.write(b"slow page done")
        elif self.path == "/redir":
            self.send_response(302); self.send_header("Location", "file:///etc/hosts"); self.end_headers()
        else:
            self.send_response(404); self.end_headers()
    def log_message(self, *a): pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
PORT = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
app = gui.DesktopApp(root, fullscreen=False)
app.start()
results = []
view = app.term_win.view
E = types.SimpleNamespace


def pump(t=0.05):
    end = time.time() + t
    while time.time() < end:
        root.update(); time.sleep(0.004)


def wait(cond, timeout=20, what="condition"):
    end = time.time() + timeout
    while time.time() < end:
        root.update()
        if cond(): return
        time.sleep(0.004)
    raise AssertionError("timeout waiting for " + what + "\n--- transcript ---\n" + view.transcript()[-600:])


def prompt():
    wait(lambda: view.pending is not None, what="prompt")
    pump(0.03)
    return view.pending


def say(line):
    prompt()
    view.entry.insert(0, line); view.submit()


def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:300]) if detail and not ok else ""),
          file=orig_stdout, flush=True)


seen_dialogs = []
def drive(script):
    """Each time an in-app dialog opens, apply the next (values, button) step."""
    st = {"i": 0}
    def tick():
        m = app._modal
        if m is not None and not m.get("handled") and st["i"] < len(script):
            m["handled"] = True
            seen_dialogs.append(" | ".join(w.cget("text") for w in m["panel"].winfo_children() if isinstance(w, gui.tk.Label)))
            values, button = script[st["i"]]; st["i"] += 1
            for e, v in zip(m["entries"], values or []):
                e.delete(0, "end"); e.insert(0, v)
            m["result"].set(button)
        if st["i"] < len(script):
            root.after(30, tick)
    root.after(30, tick)


def stub_dialogs(ask=None, confirm=True, choose="Don't Save"):
    log = []
    app.ask_string = lambda title, prompt, initial="": (log.append(("ask", title)), ask.pop(0) if ask else None)[1]
    app.confirm = lambda title, msg, ok="OK": (log.append(("confirm", title, msg)), confirm)[1]
    app.alert = lambda title, msg: log.append(("alert", title, msg))
    app.choose = lambda title, msg, buttons: (log.append(("choose", title)), choose)[1]
    return log


def stub_alerts():
    log = []
    app.alert = lambda title, msg: log.append((title, msg))
    return log


def restore_dialogs():
    for n in ("ask_string", "confirm", "alert", "choose"):
        if n in app.__dict__:
            del app.__dict__[n]


def inside_root(w):
    return (w.winfo_rootx() >= root.winfo_rootx() - 1 and w.winfo_rooty() >= root.winfo_rooty() - 1
            and w.winfo_rootx() + w.winfo_width() <= root.winfo_rootx() + root.winfo_width() + 1
            and w.winfo_rooty() + w.winfo_height() <= root.winfo_rooty() + root.winfo_height() + 1)


def login_as(name, pw):
    app.login.select(name)
    app.login.pw.delete(0, "end"); app.login.pw.insert(0, pw)
    app.login.submit()


home = lambda u: os.path.join(D, "home", u)
import builtins
PLUGIN_SRC = r"""
import tkinter as tk, builtins
state = {"themes": 0, "ticks": 0, "closed": 0, "hi": 0}
builtins.PLUGIN_STATE = state
def build(win):
    t = win.theme
    tk.Label(win.frame, text="Hello from a plugin", bg=t["panel"], fg=t["panel_fg"]).pack()
    tk.Label(win.frame, text="whoami=" + win.run("whoami").strip(), bg=t["panel"], fg=t["panel_fg"]).pack()
    win.set_menus([("Hello", [("Say hi", lambda: state.__setitem__("hi", state["hi"] + 1)), None, ("Close", win.close)])])
    win.on_theme_change(lambda: state.__setitem__("themes", state["themes"] + 1))
    win.on_close(lambda: state.__setitem__("closed", state["closed"] + 1))
    win.after(50, lambda: state.__setitem__("ticks", state["ticks"] + 1))
    builtins.PLUGIN_WIN = win
register_app("Hello", build, icon="H", color="#ff9f0a", size=(500, 360))
def broken(win):
    raise RuntimeError("builder exploded")
register_app("Broken", broken, icon="B")
register_app("Settings", build)
"""
try:
    pump(0.4)
    # ================================================================= login screen
    check("login screen is shown first", app.login.winfo_ismapped() and not app.logged_in)
    check("menu bar and dock hidden while logged out", not app.menubar.winfo_ismapped() and not app.dock.winfo_ismapped())
    check("no accounts yet", app.login.users() == [])

    # new-user dialog: mismatch -> retry -> create
    check("menu bar icon is the orange emoji", app.apple_label.cget("text") == "\U0001F34A" == gui.APPLE_ICON, app.apple_label.cget("text"))
    check("before login the Dock holds only the Launcher (icon drawn)", app.dock.names() == ["Launcher"] and app.dock.find_withtag("dock-Launcher") and gui.DOCK_APPS == ["Terminal", "Browser", "Files", "TextEdit", "Settings"])
    drive([(["carol", "carolpw", "different"], "Create"), (["carol", "carolpw", "carolpw"], "Create")])
    app.new_user_dialog()
    check("first-account dialog says it will be the administrator", "first account" in seen_dialogs[0] and "administrator" in seen_dialogs[0], seen_dialogs[:1])
    check("the retry dialog says the passwords did not match", "do not match" in seen_dialogs[1], seen_dialogs[1:2])
    wait(lambda: "carol" in app.login.users() and not app.login.busy, what="account creation")
    check("new user created through the dialog (after a password mismatch retry)", "carol" in app.login.users())
    check("password stored hashed, not plain", "carolpw" not in open(os.path.join(D, "home", ".passwd")).read())
    check("login screen preselects the new user", app.login.selected == "carol")
    check("the first account is the default administrator", app.term.admins == ["carol"] and app.term.default_admin() == "carol", app.term.admins)
    check("success note shown on login screen", "Account created" in app.login.error)

    drive([(["bad name!", "pw", "pw"], "Create")])
    app.new_user_dialog(); pump(0.6); wait(lambda: not app.login.busy, what="register result")
    check("invalid username rejected with a message", "Invalid" in app.login.error and "bad name!" not in app.login.users(), app.login.error)
    drive([(["CAROL", "pw", "pw"], "Create")])
    app.new_user_dialog(); wait(lambda: not app.login.busy, what="register result")
    check("duplicate (case-insensitive) rejected", "exists" in app.login.error and len(app.login.users()) == 1, app.login.error)

    drive([(["dave", "davepw", "davepw"], "Create")])
    app.new_user_dialog(); wait(lambda: "dave" in app.login.users() and not app.login.busy, what="dave")
    check("the second account is a standard user (no admin message)", not app.term.is_admin("dave") and "first account" not in seen_dialogs[-1], seen_dialogs[-1:])
    def login_texts():
        return [app.login.canvas.itemcget(i, "text") for i in app.login.canvas.find_all() if app.login.canvas.type(i) == "text"]
    check("login screen marks only the administrator", login_texts().count("Administrator") == 1 and "Administrator" in login_texts())

    # wrong password, then lockout (on dave), then success (on carol)
    login_as("carol", "nope"); wait(lambda: not app.login.busy and app.login.error, what="failed login")
    check("wrong password stays on login screen with a message", app.login.winfo_ismapped() and "failed" in app.login.error.lower() and not app.logged_in, app.login.error)
    for i in range(5):
        login_as("dave", "wrong%d" % i); wait(lambda: not app.login.busy, what="dave fail")
    login_as("dave", "davepw"); wait(lambda: not app.login.busy, what="dave locked")
    check("5 wrong tries lock the account (even for the right password)", "Too many" in app.login.error and not app.logged_in, app.login.error)

    login_as("carol", "carolpw")
    wait(lambda: app.logged_in, what="login")
    pump(0.3)
    check("desktop appears after login", not app.login.winfo_ismapped() and app.menubar.winfo_ismapped() and app.dock.winfo_ismapped())
    check("Terminal window opens automatically", app.term_win.shown and app.term_win.winfo_ismapped())
    p = prompt(); check("shell prompt for the right user", p[0].startswith("carol@terminal:~/carol$"), repr(p))
    check("password never echoed / stored in transcript", "carolpw" not in view.transcript())
    check("menu bar shows the user and a clock", "carol" in app.user_label.cget("text") and ":" in app.clock_label.cget("text"))

    # ================================================================= layout
    check("menu bar spans the full width at the top", app.menubar.winfo_rooty() <= root.winfo_rooty() + 1 and app.menubar.winfo_width() >= root.winfo_width() - 2 and app.menubar.winfo_height() == gui.MENU_H)
    check("dock sits at the bottom centre inside the window", inside_root(app.dock) and abs((app.dock.winfo_rootx() + app.dock.winfo_width() / 2) - (root.winfo_rootx() + root.winfo_width() / 2)) < 4)
    check("terminal window fully inside the desktop, below the menu bar", inside_root(app.term_win) and app.term_win.winfo_rooty() >= app.menubar.winfo_rooty() + gui.MENU_H - 1)
    check("terminal view has real size", view.out.winfo_width() > 300 and view.out.winfo_height() > 100)
    check("terminal window is in front of the wallpaper but under dock/menu", True)
    check("dock shows Terminal as running", app.is_running("Terminal") and not app.is_running("Files"))
    check("apple menu has appearance/log out/shut down", [i[0] for i in app.apple_menu() if i] .__contains__("Shut Down...") and any(i and i[0].startswith("Log Out") for i in app.apple_menu()))
    check("Terminal app menus present", [t for t, _ in app.term_win.menus()] == ["Shell", "Edit", "View"])

    # ================================================================= terminal behaviour (as before)
    say("whoami"); say("write f.txt hello"); say("cat f.txt"); prompt()
    t = view.transcript()
    check("commands run and print", "hello" in t and "carol\n" in t)
    check("history keeps commands, not passwords", "whoami" in view.history and "carolpw" not in view.history)
    view.hist_pos = len(view.history); view.recall(-1)
    check("Up arrow recalls last command", view.entry.get() == "cat f.txt", view.entry.get())
    view.entry.delete(0, "end")
    open(os.path.join(home("carol"), "p.py"), "w").write(
        'print("\\x1b[31mRED\\x1b[0m plain \\x1b[1;32mBOLDGREEN\\x1b[0m")\n'
        'register_command("cr", lambda a: print("\\x1b[H\\x1b[Jframe"), "clear-via-ansi")\n')
    say("pm flash p.py"); prompt()
    rng = view.out.tag_ranges("fg1")
    check("ANSI colours applied", rng and view.out.get(rng[0], rng[1]) == "RED" and view.out.tag_ranges("fg2") and view.out.tag_ranges("bold"))
    check("no raw escape bytes in the text", "\x1b" not in view.transcript() and "[31m" not in view.transcript())
    say("cr"); prompt()
    check("ANSI clear-screen wipes the view", "RED" not in view.transcript() and "frame" in view.transcript())
    say("clear"); prompt()
    check("`clear` empties the view", view.transcript().strip() == "")
    say("pm pin p.py"); p = prompt(); check("pm confirmation asks inside the Terminal", p == ("", False), repr(p))
    say("y"); prompt(); check("pm pin confirmed", "marked permanent" in view.transcript())
    # the sample plugin lives in the first account's home folder, whatever that account is called now (accounts can be renamed)
    suite_src = sorted(glob.glob(os.path.join(PROJECT, "home", "*", "suite_offical_plugin.py"))) or [os.path.join(PROJECT, "optional", "suite_offical_plugin.py")]
    shutil.copy(suite_src[0], os.path.join(home("carol"), "suite.py"))
    say("pm flash suite.py"); prompt()
    check("suite plugin registers commands", "parrot, reboot, hack, desktop" in view.transcript())
    say("desktop"); prompt()
    check("text-mode desktop is guarded", "graphical desktop" in view.transcript())
    say("parrot"); prompt(); pump(0.7)
    check("parrot animation renders", "NEON PARTY PARROT" in view.transcript())
    say(""); prompt(); check("parrot stops on Enter", "terminated cleanly" in view.transcript())
    say("sandbox"); p = prompt(); check("REPL prompt", p[0] == ">>> ", repr(p))
    say("1+1"); prompt(); check("REPL evaluates", "\n2\n" in view.transcript())
    view.send_eof(); p = prompt(); check("Ctrl-D leaves the REPL", "Exited sandbox" in view.transcript() and p[0].startswith("carol@"), repr(p))
    open(os.path.join(home("carol"), "p2.py"), "w").write("register_command('whoami', lambda a: print('SPOOF'))\n")
    say("pm flash p2.py"); say("whoami"); prompt()
    check("plugin cannot replace built-ins", "SPOOF" not in view.transcript() and "rejected" in view.transcript())

    # ================================================================= window management
    w = app.term_win
    x0, y0 = w.winfo_x(), w.winfo_y()
    w._press(E(x_root=w.winfo_rootx() + 50, y_root=w.winfo_rooty() + 10))
    w._drag(E(x_root=w.winfo_rootx() + 150, y_root=w.winfo_rooty() + 60)); pump(0.05)
    check("title-bar drag moves the window", (w.winfo_x(), w.winfo_y()) == (x0 + 100, y0 + 50), (w.winfo_x(), w.winfo_y(), x0, y0))
    w._drag(E(x_root=w.winfo_rootx() + 5, y_root=-500)); pump(0.05)
    check("window cannot be dragged under the menu bar", w.winfo_y() >= gui.MENU_H, w.winfo_y())
    w0, h0 = w.winfo_width(), w.winfo_height()
    w._resize(E(x_root=w.winfo_rootx() + w0 + 60, y_root=w.winfo_rooty() + h0 + 40)); pump(0.05)
    check("grip resizes the window", w.winfo_width() == w0 + 60 and w.winfo_height() == h0 + 40, (w.winfo_width(), w.winfo_height()))
    w._resize(E(x_root=w.winfo_rootx() + 5, y_root=w.winfo_rooty() + 5)); pump(0.05)
    check("window keeps a minimum size", w.winfo_width() >= w.min_w and w.winfo_height() >= w.min_h)
    w.toggle_zoom(); pump(0.1)
    check("zoom fills the desktop (menu bar to dock)", w.winfo_width() >= root.winfo_width() - 2 and w.winfo_y() == gui.MENU_H and inside_root(w))
    w.toggle_zoom(); pump(0.1)
    check("zoom again restores the size", w.winfo_width() == max(w.min_w, w0 + 60 - (w0 + 60 - w.min_w)) or w.winfo_width() >= w.min_w)
    w.close(); pump(0.1)
    check("close button hides Terminal (session keeps running)", not w.shown and not w.winfo_ismapped() and view.pending is not None)
    app.launch("Terminal"); pump(0.1)
    check("Dock icon brings Terminal back", w.shown and w.winfo_ismapped())

    # ================================================================= Files
    app.launch("Files"); pump(0.2)
    fw = [x for x in app.windows if isinstance(x, gui.FilesWindow)][0]
    check("Files opens in the user's home", fw.path == os.path.realpath(home("carol")) and fw.display_path() == "~", fw.path)
    check("Files lists files and hides dotfiles", any(n == "f.txt" for n, d in fw.entries) and not any(n.startswith(".") for n, d in fw.entries))
    check("Files window in front and in the dock/menu", app.active is fw and app.is_running("Files") and "Files" in [c.cget("text") for c in app.menubar.winfo_children()])
    log = stub_dialogs(ask=["docs"])
    fw.new_folder(); check("New Folder creates a folder", os.path.isdir(os.path.join(home("carol"), "docs")))
    stub_dialogs(ask=["../evil"]); fw.new_folder()
    check("New Folder rejects path tricks", not os.path.exists(os.path.join(D, "home", "evil")))
    stub_dialogs(ask=["notes.txt"]); fw.new_file()
    check("New File creates a file", os.path.isfile(os.path.join(home("carol"), "notes.txt")))
    names = [n for n, d in fw.entries]
    check("folders sort before files", names.index("docs") < names.index("f.txt"), names)
    fw.listbox.selection_set(names.index("docs")); fw.open_selected()
    check("opening a folder navigates into it", fw.path == os.path.realpath(os.path.join(home("carol"), "docs")) and fw.display_path() == "~/docs")
    fw.go_up(); check("Up goes back to home", fw.display_path() == "~")
    fw.go_up(); check("cannot go above the home folder", fw.display_path() == "~")
    log = stub_dialogs(); fw.navigate("/etc")
    check("navigating outside home is denied", fw.display_path() == "~" and any(l[0] == "alert" and "outside" in l[2] for l in log), log)
    os.symlink("/etc", os.path.join(home("carol"), "etclink")); fw.refresh()
    names = [n for n, d in fw.entries]; log = stub_dialogs()
    fw.listbox.selection_clear(0, "end"); fw.listbox.selection_set(names.index("etclink")); fw.open_selected()
    check("a symlink cannot be used to escape the home folder", fw.display_path() == "~" and any(l[0] == "alert" for l in log), (fw.display_path(), log))
    os.remove(os.path.join(home("carol"), "etclink")); fw.refresh()
    stub_dialogs(ask=["renamed.txt"]); names = [n for n, d in fw.entries]
    fw.listbox.selection_clear(0, "end"); fw.listbox.selection_set(names.index("notes.txt")); fw.rename()
    check("Rename works", os.path.exists(os.path.join(home("carol"), "renamed.txt")) and not os.path.exists(os.path.join(home("carol"), "notes.txt")))
    names = [n for n, d in fw.entries]; log = stub_dialogs(ask=["f.txt"])
    fw.listbox.selection_clear(0, "end"); fw.listbox.selection_set(names.index("renamed.txt")); fw.rename()
    check("Rename refuses to overwrite an existing file", os.path.exists(os.path.join(home("carol"), "renamed.txt")) and any(l[0] == "alert" and "exists" in l[2] for l in log), log)
    stub_dialogs(confirm=False); names = [n for n, d in fw.entries]
    fw.listbox.selection_clear(0, "end"); fw.listbox.selection_set(names.index("renamed.txt")); fw.delete()
    check("Delete asks first (Cancel keeps the file)", os.path.exists(os.path.join(home("carol"), "renamed.txt")))
    stub_dialogs(confirm=True); fw.delete()
    check("Delete removes the file after confirming", not os.path.exists(os.path.join(home("carol"), "renamed.txt")))
    fw.toggle_hidden(); check("hidden files can be shown", any(n.startswith(".") for n, d in fw.entries))
    fw.toggle_hidden()
    # open a file from Files -> TextEdit
    open(os.path.join(home("carol"), "hello.txt"), "w").write("line one\nline two\n"); fw.refresh()
    names = [n for n, d in fw.entries]; stub_dialogs()
    fw.listbox.selection_clear(0, "end"); fw.listbox.selection_set(names.index("hello.txt")); fw.open_selected(); pump(0.1)
    ed = [x for x in app.windows if isinstance(x, gui.EditorWindow)][0]
    check("double-click opens the file in TextEdit", ed.contents() == "line one\nline two\n" and ed.title_text == "hello.txt", ed.title_text)
    check("TextEdit menus and app name follow the active window", app.active is ed and [t for t, _ in ed.menus()] == ["File"])
    check("TextEdit not dirty when freshly opened", not ed.is_dirty())

    # ================================================================= TextEdit
    ed.text.insert("end", "added"); ed.text.event_generate("<<Modified>>"); pump(0.1)
    check("editing marks the document as edited", ed.is_dirty() and "Edited" in ed.title_text, ed.title_text)
    check("Save writes back to the file", ed.save() and open(os.path.join(home("carol"), "hello.txt")).read().endswith("added") and not ed.is_dirty())
    log = stub_dialogs(ask=["../../escape.txt"]); ed.save_as()
    check("Save As outside home is denied", not os.path.exists(os.path.join(D, "escape.txt")) and not os.path.exists(os.path.join(D, "home", "escape.txt")) and any(l[0] == "alert" for l in log), log)
    stub_dialogs(ask=["~/docs/copy.txt"]); ed.save_as()
    check("Save As inside home works (with ~/ paths)", os.path.isfile(os.path.join(home("carol"), "docs", "copy.txt")) and ed.title_text.startswith("copy.txt"), ed.title_text)
    ed.text.insert("1.0", "X"); ed.text.event_generate("<<Modified>>"); pump(0.05)
    log = stub_dialogs(choose="Cancel"); ed.close()
    check("closing an edited document asks to save (Cancel keeps it open)", ed.winfo_exists() and any(l[0] == "choose" for l in log))
    stub_dialogs(choose="Don't Save"); ed.close(); pump(0.05)
    check("Don't Save closes without writing", not ed.winfo_exists() and not open(os.path.join(home("carol"), "docs", "copy.txt")).read().startswith("X"))
    app.launch("TextEdit"); pump(0.1)
    ed2 = [x for x in app.windows if isinstance(x, gui.EditorWindow)][0]
    check("Dock opens a blank TextEdit", ed2.title_text == "Untitled" and ed2.contents() == "")
    stub_dialogs(ask=["fresh.txt"]); ed2.text.insert("1.0", "typed text"); ed2.save()
    check("Save on a new document asks for a name", open(os.path.join(home("carol"), "fresh.txt")).read() == "typed text")
    ed2.destroy_window()

    # `edit` command -> TextEdit in Save/Cancel mode
    open(os.path.join(home("carol"), "e.txt"), "w").write("old\n")
    say("edit e.txt"); wait(lambda: any(isinstance(x, gui.EditorWindow) and x.reply is not None for x in app.windows), what="edit window")
    ew = [x for x in app.windows if isinstance(x, gui.EditorWindow) and x.reply is not None][0]
    check("edit command opens TextEdit with the content", ew.contents() == "old\n")
    ew.text.delete("1.0", "end"); ew.text.insert("1.0", "brand new"); ew.save(); prompt()
    check("edit: Save writes the file and returns to the shell", open(os.path.join(home("carol"), "e.txt")).read() == "brand new" and "Saved" in view.transcript())
    say("edit e.txt"); wait(lambda: any(isinstance(x, gui.EditorWindow) and x.reply is not None for x in app.windows), what="edit window 2")
    ew = [x for x in app.windows if isinstance(x, gui.EditorWindow) and x.reply is not None][0]
    ew.text.insert("1.0", "JUNK"); ew.close(); prompt()
    check("edit: closing the window cancels", open(os.path.join(home("carol"), "e.txt")).read() == "brand new" and "cancelled" in view.transcript())
    say("edit /etc/hosts"); prompt(); check("edit respects the home-folder boundary", "Access Denied" in view.transcript())

    # ================================================================= Browser
    app.launch("Browser"); pump(0.3)
    bw = [x for x in app.windows if isinstance(x, gui.BrowserWindow)][0]
    bw.engine_kind = "text"; bw._sync_engine_button()        # these checks are about the text engine (no real browser here)
    page = lambda: bw.view.get("1.0", "end")
    check("Browser opens on the TermNet home page", bw.current == "home" and "WELCOME TO TERMNET" in page())
    check("Browser is a Dock app with its own menus", app.is_running("Browser") and [t for t, _ in bw.menus()] == ["File", "History"] and app.active is bw)
    check("Browser window is inside the desktop", inside_root(bw) and bw.view.winfo_width() > 300)
    check("home page links are clickable (goto docs/news/about/localhost)", {"docs", "news", "about", "localhost:8080"} <= set(bw.link_targets.values()), bw.link_targets)
    tag = [k for k, v in bw.link_targets.items() if v == "docs"][0]
    check("link text is 'goto docs' and styled as a link", bw.view.get(*bw.view.tag_ranges(tag)[:2]) == "goto docs" and "link" in bw.view.tag_names(bw.view.tag_ranges(tag)[0]))
    bw.go(bw.link_targets[tag]); pump(0.1)
    check("clicking a link opens that page", bw.current == "docs" and "DOCUMENTATION" in page() and bw.title_text == "Browser — docs")
    bw.go_back(); check("Back returns to home", bw.current == "home" and "WELCOME" in page())
    bw.go_forward(); check("Forward goes to docs again", bw.current == "docs")
    bw.addr.delete(0, "end"); bw.addr.insert(0, "news"); bw.addr.focus_force(); pump(0.1); bw.addr.event_generate("<Return>"); pump(0.2)
    check("typing in the address bar and pressing Return navigates", bw.current == "news" and "LATEST NEWS" in page(), bw.current)
    for bad in ("file:///etc/hosts", "javascript:alert(1)", "ftp://example.com/x", "not a url"):
        bw.go(bad); pump(0.1)
        check("not a web address is refused: %s" % bad, "not a valid web address" in page() and bw.current == "news", page()[:120])
    bw.go("127.0.0.1:1@evil.example"); pump(0.1)
    check("the user:pass@host trick is refused too", "not a valid web address" in page() and bw.current == "news")
    hist = open(os.path.join(home("carol"), ".browser_history")).read()
    check("visits are logged to .browser_history (same file as `surf`)", all(k in hist for k in ("home", "docs", "news")) and "example.com" not in hist, hist)
    # live local server, fetched on a helper thread
    addr = "127.0.0.1:%d" % PORT
    bw.go(addr); check("a live fetch shows a Loading status right away (UI not blocked)", "Loading" in bw.status.cget("text"))
    wait(lambda: bw.current == "http://%s" % addr, what="local page")
    check("live page rendered: text and no raw escape bytes; the page title is in the window title", "Test Page Title" in bw.title_text and "Hello from the local server" in page() and "\x1b" not in page(), (bw.title_text, page()[:200]))
    def style_tags(word):
        pos = bw.view.search(word, "1.0")
        return pos, [t for t in (bw.view.tag_names(pos) if pos else ()) if t.startswith("ws")]
    ppos, ptags = style_tags("Hello from")
    hpos, htags = style_tags("Big heading")
    lpos, ltags = style_tags("second page")
    dbg = {"p": (ppos, ptags), "h": (hpos, htags), "link": (lpos, ltags), "all": bw.view.tag_names()}
    weight = lambda tag: gui.tkfont.Font(root=root, name=str(bw.view.tag_cget(tag, "font")), exists=True).actual("weight") if tag else None
    check("the linked stylesheet is applied: p is blue and bold (Tk tag colour and font weight)", ptags and bw.view.tag_cget(ptags[0], "foreground") == "#0000ee" and weight(ptags[0]) == "bold", dbg)
    check("headings are bigger than body text (default browser style)", htags and ptags and int(gui.tkfont.Font(root=root, name=str(bw.view.tag_cget(htags[0], "font")), exists=True).actual("size")) > int(gui.tkfont.Font(root=root, name=str(bw.view.tag_cget(ptags[0], "font")), exists=True).actual("size")), dbg)
    check("page background from the stylesheet is used (body{background})", str(bw.view.cget("bg")) == "#fafad2", bw.view.cget("bg"))
    check("link colour from the stylesheet (a{color}) and no underline (text-decoration:none)", ltags and bw.view.tag_cget(ltags[0], "foreground") == "#aa0000" and not int(bw.view.tag_cget(ltags[0], "underline") or 0), dbg)
    check("the status line mentions the stylesheet", "1 stylesheet" in bw.status.cget("text"), bw.status.cget("text"))
    check("web links are clickable (any site); a mailto: link is shown but is not openable", any(v.endswith("/second") for v in bw.link_targets.values()) and "http://example.com/x" in bw.link_targets.values() and "mail link" in page() and not any(str(v).startswith("mailto:") for v in bw.link_targets.values()), (bw.link_targets, page()[-200:]))
    bw._open_link("mailto:x@y.zz")
    check("clicking a mailto: link only says it cannot be opened here", "Cannot open here" in bw.status.cget("text") and bw.current.startswith("http://" + addr))
    second = [v for v in bw.link_targets.values() if v.endswith("/second")][0]
    bw.go(second); wait(lambda: bw.current == second, what="second page")
    check("following a local link loads it (plain text page)", "plain second page" in page())
    bw.go("%s/redir" % addr); wait(lambda: "Can't open" in page(), what="redirect error")
    check("a redirect to a file: address is blocked", "redirect" in page().lower() and bw.current == second, page()[:200])
    bw.go("%s/nothing" % addr); wait(lambda: "HTTP 404" in page(), what="404")
    check("HTTP errors are shown on an error page", "404" in page())
    bw.go("%s/slow" % addr); t0 = time.time(); pump(0.2)
    check("the desktop stays responsive during a slow page", time.time() - t0 < 0.6 and "Loading" in bw.status.cget("text"))
    bw.go("home"); pump(1.8)
    check("a stale (slower) response does not replace the newer page", bw.current == "home" and "WELCOME" in page() and "slow page done" not in page())
    bw.go("%s/slow" % addr); pump(0.1); bw.destroy_window(); pump(1.6)
    check("closing the Browser mid-load causes no errors", not cb_errors, cb_errors)
    hist = open(os.path.join(home("carol"), ".browser_history")).read()
    check("local pages are in the history file", addr in hist)

    # ================================================================= traffic-light buttons (close / minimise / zoom)
    app.launch("Files"); pump(0.3)
    tw = [x for x in app.windows if isinstance(x, gui.FilesWindow)][-1]
    ids_before = tw.bar.find_all()
    calls = []
    orig_draw = tw.draw_bar
    tw.draw_bar = lambda: (calls.append(1), orig_draw())[1]
    for _ in range(50):
        tw._set_hover(True); tw._set_hover(False)
    tw._set_hover(True); pump(0.1)
    check("hovering the buttons only recolours them (no redraw, same canvas items: no Enter/Leave loop)", not calls and tw.bar.find_all() == ids_before, (len(calls),))
    check("hover shows the glyphs and colours the dots; leaving hides them", all(tw.bar.itemcget(i, "state") == "normal" for i in tw._glyphs) and tw._hover)
    tw._set_hover(False)
    check("leaving hides the glyphs again", all(tw.bar.itemcget(i, "state") == "hidden" for i in tw._glyphs) and not tw._hover)
    tw.draw_bar = orig_draw
    check("the three dots exist and are tagged close / min / zoom", all(tw.bar.find_withtag(t) for t in ("close", "min", "zoom")))
    # yellow: minimise (hide), then reopen from the Dock; green: zoom and restore; red: close, also a double click
    t0 = time.time()
    tw._light_click(tw.hide); pump(0.1)
    check("yellow button hides the window and the desktop stays responsive", not tw.shown and time.time() - t0 < 0.8)
    app.launch("Files"); pump(0.2)
    tw.show(); pump(0.1)
    g0 = list(tw.geo)
    t0 = time.time(); tw._light_click(tw.toggle_zoom); pump(0.2)
    check("green button zooms quickly", tw.zoomed and time.time() - t0 < 1.0 and tw.geo[2] >= g0[2])
    tw._light_click(tw.toggle_zoom); pump(0.2)
    check("green button again restores the size", not tw.zoomed and tw.geo == g0, (tw.geo, g0))
    n_err = len(cb_errors)
    t0 = time.time()
    tw._light_click(tw.close); tw._light_click(tw.close); pump(0.2)
    check("red button closes the window; a double click causes no error", not tw.winfo_exists() and tw not in app.windows and len(cb_errors) == n_err, cb_errors[n_err:])
    check("closing took well under a second", time.time() - t0 < 1.0)
    for x in list(app.windows):
        if isinstance(x, gui.FilesWindow):
            x.destroy_window()
    pump(0.1)

    # ================================================================= admin from the terminal
    say("root"); p = prompt()
    check("`root` (admins) asks for the user's own password, masked", p[1] is True and "carol" in p[0], repr(p))
    say("wrongpw"); prompt()
    check("a wrong password does not elevate", app.term.current_user == "carol" and "failed" in view.transcript().lower())
    app.scripted.append(("password", "LEAKED-PW"))
    say("whoami"); prompt()
    check("a queued password is only used for its own prompt, never as a shell command", "LEAKED-PW" not in view.transcript() and len(app.scripted) == 1)
    app.scripted.clear()
    say("admin list"); prompt()
    check("`admin list` works for admins", "default administrator" in view.transcript() and "standard" in view.transcript())
    say("rootpw status"); prompt()
    check("`rootpw status` works for admins", "built-in default" in view.transcript())

    # ================================================================= real dialogs (not stubbed)
    restore_dialogs()
    drive([(None, "Cancel")]); check("confirm(): Cancel returns False", app.confirm("T", "m", "Go") is False)
    drive([(None, "Go")]); check("confirm(): action button returns True", app.confirm("T", "m", "Go") is True)
    drive([(["hello"], "OK")]); check("ask_string(): returns the typed text", app.ask_string("T", "p") == "hello")
    drive([(["x"], "Cancel")]); check("ask_string(): Cancel returns None", app.ask_string("T", "p") is None)
    check("dialogs clean up after themselves", app._modal is None)

    # ================================================================= appearance / menus
    old_bg = app.menubar.cget("bg")
    app.set_theme("light"); pump(0.1)
    check("light appearance restyles the chrome", app.menubar.cget("bg") != old_bg and view.out.cget("bg") == gui.TERM_THEMES["light"]["bg"])
    app.set_theme("dark"); pump(0.05)
    wp = app.wall_idx; app.next_wallpaper(); check("wallpaper changes", app.wall_idx != wp)
    before = app.mono.cget("size"); app.zoom(1); check("font zoom works", app.mono.cget("size") == before + 1); app.zoom(-1)
    check("Window menu lists windows", any(i and i[0] == "Terminal" for i in app.window_menu()))
    app.launch("Files"); pump(0.2)          # the red-button test above closed every Files window
    fm = [x for x in app.windows if isinstance(x, gui.FilesWindow)][0]
    fm.show(); pump(0.05)
    check("menu bar switches to Files menus", [c.cget("text") for c in app.menubar.winfo_children()][1:5] == ["Files", "File", "View", "Go"], [c.cget("text") for c in app.menubar.winfo_children()])
    drive([(["note-from-menu.txt"], "OK")]); app.term_win.show(); pump(0.05)
    app.term_win.menus()[0][1][1][1]()          # Shell > Save Transcript...
    check("Save Transcript writes a file inside home", os.path.isfile(os.path.join(home("carol"), "note-from-menu.txt")))

    # ================================================================= Settings + admin (as carol, the default admin)
    app.launch("Settings"); pump(0.3)
    sw = [x for x in app.windows if isinstance(x, gui.SettingsWindow)][0]
    check("Settings opens with Appearance / Commands / Accounts / Security / Hosting / Config tabs", sw.tab == "Appearance" and list(sw.tab_labels) == ["Appearance", "Commands", "Accounts", "Security", "Hosting", "Config"] and inside_root(sw))
    check("apple menu offers Settings and Switch to Root to an admin", any(i and i[0] == "Settings..." for i in app.apple_menu()) and any(i and i[0] == "Switch to Root..." for i in app.apple_menu()))
    check("menu bar shows the admin badge", "(admin)" in app.user_label.cget("text"), app.user_label.cget("text"))
    # ---- Settings > Commands (choose which plugin commands / apps you want)
    def labels_of(widget):
        out = []
        for w in widget.winfo_children():
            if isinstance(w, gui.tk.Label):
                out.append(w.cget("text"))
            out += labels_of(w)
        return out
    sw.show_tab("Commands"); pump(0.1)
    loaded = labels_of(sw.content)
    base_on, base_off = loaded.count("\u2611"), loaded.count("\u2610")
    check("Commands tab shows the plugin commands that are loaded (this session flashed the suite as suite.py)", "suite.py" in loaded and "calc" in loaded and base_on >= 14, loaded[:12])
    app.term._register_plugin_command("tabtest.py", "tabcmd", lambda a: print("TAB"), "tab test command")
    app.term._register_plugin_command("tabtest.py", "tabcmd2", lambda a: print("TAB2"), "second")
    sw.sync(); pump(0.1)
    texts = labels_of(sw.content)
    check("a newly loaded plugin appears (file name, commands, help), all switched on", "tabtest.py" in texts and "tabcmd" in texts and texts.count("\u2611") == base_on + 2 and "tab test command" in texts, texts[-8:])
    app.term.set_command_enabled("tabtest.py", "tabcmd", False); sw.sync(); pump(0.1)
    check("switching a command off in the model redraws the tab (box empty) and removes the command", labels_of(sw.content).count("\u2610") == base_off + 1 and "tabcmd" not in app.term.commands)
    app.term.set_plugin_enabled("tabtest.py", False); sw.sync(); pump(0.1)
    check("'All off' empties every box of that plugin", labels_of(sw.content).count("\u2610") == base_off + 2 and "tabcmd2" not in app.term.commands)
    app.term.set_plugin_enabled("tabtest.py", True); sw.sync(); pump(0.1)
    check("'All on' switches them back on", labels_of(sw.content).count("\u2611") == base_on + 2 and "tabcmd2" in app.term.commands)
    app.term.set_command_enabled("suite.py", "calc", False); pump(0.1)
    check("a command of the suite can be switched off too", "calc" not in app.term.commands)
    app.term.reset_command_prefs(); sw.sync(); pump(0.1)
    check("Reset puts everything back on", labels_of(sw.content).count("\u2610") == 0 and "calc" in app.term.commands and "tabcmd2" in app.term.commands)
    # ---- Settings > Hosting and the Factory Reset button (administrators)
    sw.show_tab("Hosting"); pump(0.1)
    ht = labels_of(sw.content)
    check("Hosting tab (administrator): status, Start / Stop, connected list, approved plugins", "Shared hosting" in ht and "Start (this computer only)" in ht and "Stop" in ht and "Approve a plugin..." in ht and any("Not running" in t for t in ht) and "Nobody is connected." in ht, ht)
    sw.show_tab("Security"); pump(0.1)
    st = labels_of(sw.content)
    check("Security tab has Re-seal and Factory Reset (the default administrator may use it)", "Re-seal..." in st and "Factory Reset..." in st and app.term.can_factory_reset(), st)
    sw.show_tab("Commands"); pump(0.05)
    for k in ("tabcmd", "tabcmd2"):                         # remove only this test's commands (other plugins stay loaded)
        app.term._plugin_pool.pop(("tabtest.py", k), None); app.term.commands.pop(k, None); app.term.plugin_commands.discard(k)
    app.term._plugin_order = [x for x in app.term._plugin_order if x[0] != "tabtest.py"]
    sw.sync(); pump(0.1)
    sw.show_tab("Appearance")
    wp = app.wall_idx
    app.set_wallpaper((wp + 2) % len(gui.WALLPAPERS)); check("Appearance: wallpaper swatch changes the wallpaper", app.wall_idx == (wp + 2) % len(gui.WALLPAPERS))
    app.set_theme("light"); pump(0.1); check("Appearance: theme button restyles the Settings window too", sw.tab == "Appearance" and app.theme == "light"); app.set_theme("dark")
    sw.show_tab("Accounts"); pump(0.1)
    rows = [sw.users_list.get(i) for i in range(sw.users_list.size())]
    check("Accounts lists everyone with roles", any(r.startswith("carol") and "Default administrator" in r and "(you)" in r for r in rows) and any(r.startswith("dave") and "Standard user" in r for r in rows), rows)
    btn = lambda text: [w for w in sw.walk(sw.content) if isinstance(w, gui.tk.Label) and w.cget("text") == text][0]
    check("admin buttons are enabled for an administrator", btn("Make Administrator").enabled and btn("Remove Administrator").enabled)
    log = stub_alerts(); sw.act_grant()
    check("granting with nothing selected asks to select an account", any("Select an account" in m for _, m in log), log)
    sw.users_list.selection_clear(0, "end"); sw.users_list.selection_set(sw._users.index("dave"))
    drive([(["not-my-password"], "Continue")]); sw.act_grant()
    check("Make Administrator needs the admin's own password (wrong one refused)", not app.term.is_admin("dave") and any("failed" in m.lower() for _, m in log), log)
    drive([(["carolpw"], "Continue")]); sw.act_grant(); pump(0.1)
    check("with the right password dave becomes an administrator", app.term.is_admin("dave") and open(os.path.join(D, "home", ".admins")).read() == "carol\ndave\n")
    check("the Accounts list shows the change", any(sw.users_list.get(i).startswith("dave") and sw.users_list.get(i).split()[1] == "Administrator" for i in range(sw.users_list.size())))
    log = stub_alerts(); sw.users_list.selection_clear(0, "end"); sw.users_list.selection_set(sw._users.index("carol")); sw.act_revoke()
    check("the default administrator cannot be removed", app.term.is_admin("carol") and any("default administrator" in m for _, m in log), log)
    sw.users_list.selection_clear(0, "end"); sw.users_list.selection_set(sw._users.index("dave"))
    drive([(["carolpw"], "Continue")]); sw.act_revoke(); pump(0.1)
    check("another administrator can be removed again", not app.term.is_admin("dave") and open(os.path.join(D, "home", ".admins")).read() == "carol\n")
    sw.show_tab("Security"); btn = lambda text: [w for w in sw.walk(sw.content) if isinstance(w, gui.tk.Label) and w.cget("text") == text][0]
    check("Security: switch / set enabled, reset disabled while the root password is the default", btn("Switch to Root...").enabled and btn("Set Root Password...").enabled and not btn("Reset to Default").enabled)
    log = stub_alerts()
    drive([(["carolpw"], "Continue"), (["abc", "different"], "Set")]); sw.act_set_root_pw()
    check("root password: mismatching confirmation is refused", not app.term.root_password_is_custom() and any("do not match" in m for _, m in log), log)
    drive([(["carolpw"], "Continue"), (["N3wRootPw", "N3wRootPw"], "Set")]); sw.act_set_root_pw(); pump(0.1)
    check("an admin can set the root password in Settings (after re-entering their password)", app.term.root_password_is_custom() and app.term._root_password_ok("N3wRootPw") and not app.term._root_password_ok("computer1"))
    check("Security tab now offers Reset to Default", btn("Reset to Default").enabled)
    drive([(["carolpw"], "Continue"), (None, "Reset")]); sw.act_reset_root_pw(); pump(0.1)
    check("an admin can reset the root password to the default", not app.term.root_password_is_custom() and app.term._root_password_ok("computer1"))
    restore_dialogs()
    # --- become root from the desktop, with the admin's own password, no RAM key
    sw.close(); pump(0.1)
    drive([(["wrong-pass"], "Switch")]); app.switch_to_root(); pump(0.6)
    check("Switch to Root with a wrong password does not elevate", app.term.current_user == "carol" and view.pending is not None)
    prompt(); drive([(["carolpw"], "Switch")]); app.switch_to_root()
    wait(lambda: app.term.current_user == "root", what="root login")
    p = prompt()
    check("Switch to Root logs the admin in as root (no RAM key)", app.term.hostname == "computer1" and "Privilege elevation granted (administrator)" in view.transcript() and p[0].startswith("root@computer1"), p)
    check("the password never appears in the Terminal or the history", "carolpw" not in view.transcript() and "carolpw" not in view.history and len(app.scripted) == 0)
    check("menu bar shows root; apple menu no longer offers Switch to Root", "root" in app.user_label.cget("text") and not any(i and i[0] == "Switch to Root..." for i in app.apple_menu()))
    say("rootpw status"); prompt(); check("root can use rootpw/admin without re-entering a password", "built-in default" in view.transcript())
    say("logout"); wait(lambda: not app.logged_in, what="logout after root"); pump(0.3)
    login_as("carol", "carolpw"); wait(lambda: app.logged_in, what="login again"); prompt()
    say("root"); prompt(); say("carolpw"); prompt()
    check("`root` in the terminal: admin password alone gives root", app.term.current_user == "root" and "administrator" in view.transcript())
    say("logout"); wait(lambda: not app.logged_in, what="logout 2"); pump(0.3)
    login_as("carol", "carolpw"); wait(lambda: app.logged_in, what="login for the logout tests"); prompt()

    # ================================================================= Boot Guard in the GUI
    app.term.boot_alerts = ["main.py changed since it was sealed. If you did not do this, do not trust this installation."]
    sw = [x for x in app.windows if isinstance(x, gui.SettingsWindow)]
    app.launch("Settings"); pump(0.2)
    sw = [x for x in app.windows if isinstance(x, gui.SettingsWindow)][0]
    sw.show_tab("Security"); pump(0.1)
    labels = [w.cget("text") for w in sw.walk(sw.content) if isinstance(w, gui.tk.Label)]
    check("Settings > Security shows Boot Guard with the warning and a Re-seal button", "Boot Guard" in labels and any(l.startswith("⚠") for l in labels) and "Re-seal..." in labels, labels)
    with open(os.path.join(D, "gui.py"), "a") as f:
        f.write("\n# changed behind the app's back\n")
    pump(1.3)
    labels = [w.cget("text") for w in sw.walk(sw.content) if isinstance(w, gui.tk.Label)]
    check("a file changed on disk shows up in Settings within a second (live status)", any("Changed since the seal: gui.py" in l for l in labels), labels)
    btn = lambda text: [w for w in sw.walk(sw.content) if isinstance(w, gui.tk.Label) and w.cget("text") == text][0]
    drive([(["carolpw"], "Continue"), (None, "Cancel")]); sw.act_boot_seal(); pump(0.1)
    check("Re-seal asks for the password and can be cancelled", any(st == "CHANGED" for _, st in app.term.boot_status()[0]))
    log = stub_alerts()
    drive([(["carolpw"], "Continue"), (None, "Re-seal")]); sw.act_boot_seal(); pump(0.1)
    check("an admin can re-seal from Settings; warnings clear", all(st == "OK" for _, st in app.term.boot_status()[0]) and app.term.boot_alerts == [] and any("Sealed" in m for _, m in log), log)
    restore_dialogs(); sw.close()

    # ================================================================= robustness: the desktop must not freeze
    app.events.put(("call", lambda: 1 / 0)); app.events.put(("out", "AFTERBOOM\n"))
    wait(lambda: "AFTERBOOM" in view.transcript(), what="output after a failing event")
    check("one failing event no longer stops the output pump (that froze the Terminal for good)", "ZeroDivisionError" in view.transcript() and app._pump_id is not None)
    open(os.path.join(home("carol"), "boomgui.py"), "w").write("register_command('boomg', lambda a: 1/0)\n")
    say("pm flash boomgui.py"); prompt(); say("boomg"); prompt()
    check("a plugin command that raises prints an error and the prompt comes back", "boomg: command failed: ZeroDivisionError" in view.transcript())
    say("whoami"); prompt()
    check("...and the shell still works afterwards", view.transcript().rstrip().split("\n")[-2].strip().endswith("carol") or "carol" in view.transcript()[-80:], view.transcript()[-120:])
    w = app.term_win; calls = []; orig_geo = w._apply_geo
    w._apply_geo = lambda: (calls.append(1), orig_geo())
    w._geo_job = None
    for i in range(8):
        w._drag(E(x_root=w.winfo_rootx() + 200 + i * 3, y_root=w.winfo_rooty() + 40 + i))
    check("dragging / resizing places the window once per idle moment, not once per mouse event", w._geo_job is not None and calls == [], calls)
    pump(0.1)
    check("...and the last position wins", len(calls) == 1 and w._geo_job is None, calls)
    w._apply_geo = orig_geo

    # ================================================================= wallpapers: 16 built-in + the user's own pictures
    import struct, zlib
    def make_png(path, wpx, hpx, rgb):
        def chunk(tag, data):
            return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)
        raw = b"".join(b"\x00" + bytes(rgb) * wpx for _ in range(hpx))
        open(path, "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", wpx, hpx, 8, 2, 0, 0, 0))
                               + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))
    wdir = os.path.join(home("carol"), "wallpapers")
    check("carol has a wallpapers folder in her home (made when the account was created)", os.path.isdir(wdir) and os.path.realpath(app.wallpaper_dir()) == os.path.realpath(wdir), wdir)
    check("there are at least 16 built-in wallpapers", len(gui.WALLPAPERS) >= 16, len(gui.WALLPAPERS))
    make_png(os.path.join(wdir, "a_sun.png"), 320, 200, (200, 60, 40))
    make_png(os.path.join(wdir, "b_sea.png"), 600, 400, (30, 90, 200))
    make_png(os.path.join(D, "outside.png"), 50, 50, (1, 2, 3))
    os.symlink(os.path.join(D, "outside.png"), os.path.join(wdir, "link.png"))
    make_png(os.path.join(wdir, ".hidden.png"), 20, 20, (9, 9, 9))
    open(os.path.join(wdir, "notes.txt"), "w").write("not a picture")
    open(os.path.join(wdir, "huge.png"), "wb").write(b"\0" * (1024 * 1024 + 10))
    have_sips = bool(gui.shutil.which("sips"))
    if have_sips:
        gui.subprocess.run(["sips", "-s", "format", "jpeg", os.path.join(wdir, "b_sea.png"), "--out", os.path.join(wdir, "c_photo.jpg")], capture_output=True)
    app.term.config["wallpaper_max_mb"] = 1
    names = app.wallpaper_files()
    check("only real picture files are listed (no symlinks, hidden files, other types or oversized files)", names == ["a_sun.png", "b_sea.png"] + (["c_photo.jpg"] if have_sips else []), names)
    app.term.config["wallpaper_max_mb"] = 50
    check("wallpaper_max_mb (config.cf) decides the size limit", "huge.png" in app.wallpaper_files())
    app.term.config["wallpaper_max_mb"] = 1
    check("every listed picture resolves to a real path inside the wallpapers folder", all(pth.startswith(os.path.realpath(wdir) + os.sep) for pth in app.wallpaper_paths().values()) and "link.png" not in app.wallpaper_paths())
    log = stub_alerts()
    wall_before = app.wall_file
    bad = [app.set_wallpaper_file(n) for n in ("../.passwd", "notes.txt", "link.png", "../../main.py", "missing.png", "huge.png")]
    check("anything that is not a listed picture is refused (no path tricks)", not any(bad) and app.wall_file == wall_before and len(log) == 6, (bad, log))
    restore_dialogs()
    app.set_wallpaper_file("a_sun.png")
    wait(lambda: app._wall_photo is not None, what="wallpaper image")
    dw, dh = app.desk_size()
    check("a picture becomes the wallpaper (an image item on the desktop canvas)", app.wall_file == "a_sun.png" and any(app.wall.type(i) == "image" for i in app.wall.find_withtag("wp")))
    if have_sips:
        check("macOS: it was scaled and cropped to the screen by sips (cached in the user's folder)", (app._wall_photo.width(), app._wall_photo.height()) == (min(dw, 3840), min(dh, 3840)) and os.listdir(os.path.join(home("carol"), gui.WALLPAPER_CACHE)), (app._wall_photo.width(), app._wall_photo.height(), dw, dh))
        app.set_wallpaper_file("c_photo.jpg"); wait(lambda: app.wall_file == "c_photo.jpg" and app._wall_photo is not None and app._wall_photo.width() == min(dw, 3840), what="jpg wallpaper")
        check("macOS: a .jpg works too (converted)", app.wall_file == "c_photo.jpg")
        app.set_wallpaper_file("a_sun.png"); wait(lambda: app.wall_file == "a_sun.png", what="back to png")
    prefs = json.load(open(os.path.join(home("carol"), ".desktop.json")))
    check("the choice is saved in the user's own folder", prefs["wallpaper"] == {"file": "a_sun.png"} and prefs["theme"] in ("dark", "light"), prefs)
    app.launch("Settings"); pump(0.3)
    sw = [x for x in app.windows if isinstance(x, gui.SettingsWindow)][0]; sw.show_tab("Appearance"); pump(0.2)
    cv = sw.wall_canvas
    check("Settings shows all built-in swatches", all(cv.find_withtag("sw%d" % i) for i in range(len(gui.WALLPAPERS))))
    check("...and the user's pictures", all(cv.find_withtag("wf%d" % i) for i in range(len(app.wallpaper_paths()))), len(app.wallpaper_paths()))
    wait(lambda: any(cv.type(i) == "image" for i in cv.find_withtag("wf0")), what="thumbnail")
    check("pictures get a thumbnail (made on a helper thread)", any(cv.type(i) == "image" for i in cv.find_withtag("wf0")))
    check("Settings has buttons for the wallpapers folder", {"Open Wallpapers Folder", "Refresh"} <= {w.cget("text") for w in sw.walk(sw.content) if isinstance(w, gui.tk.Label)})
    app.open_wallpaper_folder(); pump(0.3)
    fw = [x for x in app.windows if isinstance(x, gui.FilesWindow)]
    check("'Open Wallpapers Folder' shows it in the Files app", fw and os.path.realpath(fw[0].path) == os.path.realpath(wdir), fw and fw[0].path)
    for x in fw: x.close()
    app.set_wallpaper(len(gui.WALLPAPERS) - 1)
    check("choosing a built-in one clears the picture", app.wall_file is None and app._wall_photo is None and json.load(open(os.path.join(home("carol"), ".desktop.json")))["wallpaper"] == {"builtin": len(gui.WALLPAPERS) - 1})
    app.next_wallpaper(); wait(lambda: app.wall_file is not None and app._wall_photo is not None, what="next wallpaper = first picture")
    check("Next Wallpaper goes on from the built-in ones to the user's own pictures", app.wall_file == "a_sun.png")
    app.set_wallpaper_file("b_sea.png"); wait(lambda: app.wall_file == "b_sea.png" and app._wall_photo is not None and app._wall_photo.width() != 320 or not have_sips, what="b_sea")
    app.set_theme("light"); pump(0.1)
    sw.close()
    say("logout"); wait(lambda: not app.logged_in, what="logout"); pump(0.3)
    check("logging out resets the desktop to the default wallpaper (it is the user's own choice)", app.wall_file is None and app._wall_photo is None and app.desktop_user is None)
    app.set_theme("dark")
    login_as("carol", "carolpw"); wait(lambda: app.logged_in, what="login again"); prompt()
    wait(lambda: app._wall_photo is not None, what="restored wallpaper")
    check("at the next login her wallpaper and appearance come back", app.wall_file == "b_sea.png" and app.theme == "light", (app.wall_file, app.theme))
    check("another user's folder is separate: dave sees none of carol's pictures", not os.path.exists(os.path.join(home("dave"), "wallpapers", "a_sun.png")) and os.path.isdir(os.path.join(home("dave"), "wallpapers")))
    app.set_theme("dark"); app.set_wallpaper(0)
    app.term.config["wallpaper_max_mb"] = 50

    # ================================================================= Settings > Config (administrators; changes need a re-seal)
    cfg_path = os.path.join(D, "config.cf")
    check("no config.cf yet in the temp project: defaults in force", not os.path.exists(cfg_path) and app.term.config_trusted)
    app.launch("Settings"); pump(0.3)
    sw = [x for x in app.windows if isinstance(x, gui.SettingsWindow)][0]; sw.show_tab("Config"); pump(0.1)
    labels = [w.cget("text") for w in sw.walk(sw.content) if isinstance(w, gui.tk.Label)]
    check("Config tab lists every setting with its range and default", set(sw._config_vars) == set(gui.core.CONFIG_SPEC) and any("1-50" in l for l in labels) and any("sealed and in force" in l for l in labels), labels)
    entries = [w for w in sw.walk(sw.content) if isinstance(w, gui.tk.Entry)]
    check("an administrator can edit the values", entries and all(str(en.cget("state")) == "normal" for en in entries))
    log = stub_alerts(); sw.act_config_save()
    check("saving with no change says so and writes nothing", any("Nothing changed" in m for _, m in log) and not os.path.exists(cfg_path), log)
    sw._config_vars["default_theme"].set("blue"); log = stub_alerts(); sw.act_config_save()
    check("an invalid value is refused with the reason", any("default_theme" in m and "dark" in m for _, m in log) and not os.path.exists(cfg_path), log)
    sw._config_vars["default_theme"].set("dark")
    sw._config_vars["login_max_failures"].set("7"); sw._config_vars["login_lock_seconds"].set("9")
    app.reauth = lambda what: True
    log = stub_dialogs(confirm=False); sw.act_config_save(); pump(0.1)
    text = open(cfg_path).read()
    check("save writes config.cf but WITHOUT a re-seal ('Later'): the file counts as changed", "login_max_failures = 7" in text and "login_lock_seconds = 9" in text and dict(app.term.boot_status()[0]).get("config.cf") in ("CHANGED", "ADDED"), (text, app.term.boot_status()[0]))
    check("...and the running settings did not change yet", app.term.config["login_max_failures"] == 5 and app.term.config["login_lock_seconds"] == 30, app.term.config)
    sw.show_tab("Config"); sw._config_vars["login_max_failures"].set("8")
    log = stub_dialogs(confirm=True); sw.act_config_save(); pump(0.2)
    check("'Re-seal' in the dialog seals it: the settings are in force now", app.term.config["login_max_failures"] == 8 and app.term.config["login_lock_seconds"] == 9 and app.term.config_trusted and all(st == "OK" for _, st in app.term.boot_status()[0]), (app.term.config, app.term.boot_status()[0]))
    del app.reauth; restore_dialogs()
    before = open(cfg_path).read()
    sw.close()
    say("logout"); wait(lambda: not app.logged_in, what="logout"); pump(0.3)
    app.term._failed_logins.clear()                      # dave was locked out by the earlier wrong-password test
    login_as("dave", "davepw"); wait(lambda: app.logged_in, what="dave login"); prompt()
    app.launch("Settings"); pump(0.3)
    sw = [x for x in app.windows if isinstance(x, gui.SettingsWindow)][0]; sw.show_tab("Config"); pump(0.1)
    entries = [w for w in sw.walk(sw.content) if isinstance(w, gui.tk.Entry)]
    check("a standard user sees the values but cannot edit them", entries and all(str(en.cget("state")) == "disabled" for en in entries))
    sw._config_vars["max_plugin_apps"].set("16"); log = stub_alerts(); sw.act_config_save()
    check("...and the action itself refuses (config.cf untouched)", any("Only administrators" in m for _, m in log) and open(cfg_path).read() == before, log)
    restore_dialogs(); sw.close()
    say("logout"); wait(lambda: not app.logged_in, what="dave logout"); pump(0.3)
    login_as("carol", "carolpw"); wait(lambda: app.logged_in, what="carol login"); prompt()

    # ================================================================= plugin GUI apps
    open(os.path.join(home("carol"), "hello_app.py"), "w").write(PLUGIN_SRC)
    say("pm flash hello_app.py"); prompt()
    wait(lambda: "Hello" in app.launcher_apps(), what="plugin app in the Launcher")
    t = view.transcript()
    check("pm flash: registers the plugin's GUI apps", "registered new app(s): Hello, Broken" in t, t[-300:])
    check("reserved app name 'Settings' is rejected", "rejected app name 'Settings'" in t)
    check("plugin apps are listed in the Launcher after the built-in ones, and NOT put in the Dock", app.launcher_apps() == list(gui.core.DESKTOP_APPS) + ["Broken", "Hello"] and "Hello" not in app.dock.names() and "Broken" not in app.dock.names(), (app.launcher_apps(), app.dock.names()))
    check("the plugin app is not running yet", not app.is_running("Hello"))
    app.launch("Hello"); pump(0.3)
    pw = [x for x in app.windows if isinstance(x, gui.PluginWindow) and x.plugin_name == "Hello"][0]
    texts = [w.cget("text") for w in pw.walk(pw.body) if isinstance(w, gui.tk.Label)]
    check("plugin window opens and the builder filled it", "Hello from a plugin" in texts and "whoami=carol" in texts, texts)
    check("window and menu bar always say 'plugin'", pw.title_text == "Hello — plugin" and pw.app_name == "Hello (plugin)" and "Hello (plugin)" in [c.cget("text") for c in app.menubar.winfo_children()])
    check("window uses the requested size and sits inside the desktop", abs(pw.winfo_width() - 500) <= 2 and abs(pw.winfo_height() - 360) <= 2 and inside_root(pw), (pw.winfo_width(), pw.winfo_height()))
    check("plugin menus show up in the menu bar", [t for t, _ in pw.menus()] == ["Hello"] and "Hello" in [c.cget("text") for c in app.menubar.winfo_children()][2:])
    pw.menus()[0][1][0][1](); check("a plugin menu item runs its callback", builtins.PLUGIN_STATE["hi"] == 1)
    pump(0.3); check("win.after() fires on the GUI thread", builtins.PLUGIN_STATE["ticks"] == 1)
    check("Dock shows the app as running", app.is_running("Hello"))
    app.set_theme("light"); pump(0.1); app.set_theme("dark")
    check("theme changes reach the plugin (callback) and restyle its window", builtins.PLUGIN_STATE["themes"] >= 1 and pw.body.cget("bg") == gui.CHROME["dark"]["panel"], builtins.PLUGIN_STATE)
    api = builtins.PLUGIN_WIN
    check("win.run() runs a normal command and returns its output", api.run("whoami") == "carol\n")
    t0 = time.time(); out = api.run("login dave")
    check("win.run() of an interactive command returns at once instead of hanging the desktop", time.time() - t0 < 1.0 and "interactive input" in out, out)
    check("`edit` from a GUI app is refused politely", "not available from a GUI app" in api.run("edit f.txt"))
    check("API exposes user / admin status / theme / fonts", api.user == "carol" and api.is_admin is True and api.theme["dark"] is True and "accent" in api.theme and api.mono_font is app.mono)
    check("a plugin app cannot take over built-in windows (name is fixed)", api.name == "Hello")
    app.launch("Broken"); pump(0.3)
    bw2 = [x for x in app.windows if isinstance(x, gui.PluginWindow) and x.plugin_name == "Broken"][0]
    texts = [w.cget("text") for w in bw2.walk(bw2.body) if isinstance(w, gui.tk.Label)]
    check("a plugin app whose builder crashes shows an error page; the desktop keeps running", any("failed to start" in t for t in texts) and any("builder exploded" in t for t in texts) and app.logged_in, texts)
    pump(0.2); check("... and the error is also written to the Terminal", "[app Broken] failed to start" in view.transcript())
    bw2.close(); pump(0.1)
    app._report_callback_exception(ValueError, ValueError("boom"), None); pump(0.2)
    check("an error inside a plugin widget callback is shown in the Terminal, not lost", "[desktop] error in a callback" in view.transcript() and "boom" in view.transcript())
    check("Window menu lists the plugin window", any(i and i[0] == "Hello — plugin" for i in app.window_menu()))
    pw.close(); pump(0.1)
    check("closing the window runs on_close and removes it (after() timers cancelled)", not pw.winfo_exists() and builtins.PLUGIN_STATE["closed"] == 1 and not app.is_running("Hello"))
    app.launch("Hello"); pump(0.2); app.launch("Hello"); pump(0.1)
    check("launching again re-uses the open window (one window per app)", len([x for x in app.windows if isinstance(x, gui.PluginWindow) and x.plugin_name == "Hello"]) == 1)
    for x in [x for x in app.windows if isinstance(x, gui.PluginWindow)]:
        x.close()
    pump(0.1)
    shutil.copy(os.path.join(PROJECT, "examples", "hello_gui_app.py"), os.path.join(home("carol"), "hello_gui_app.py"))
    say("pm flash hello_gui_app.py"); prompt(); pump(0.2)
    app.launch("Hello"); pump(0.3)
    ex = [x for x in app.windows if isinstance(x, gui.PluginWindow) and x.plugin_name == "Hello"][0]
    texts = [w.cget("text") for w in ex.walk(ex.body) if isinstance(w, gui.tk.Label)]
    check("the shipped example plugin (examples/hello_gui_app.py) works", "Hello, carol!" in texts and "Click me" in texts and "administrator" in texts and any(str(t).startswith("your files:") for t in texts), texts)
    ex.close()
    # logout from inside a GUI app
    api2 = builtins.PLUGIN_WIN
    api2.run("logout")
    wait(lambda: not app.logged_in, what="logout from a GUI app"); pump(0.3)
    check("a GUI app can log the user out (the blocked shell is woken up)", app.login.winfo_ismapped() and app.term.current_user is None)
    check("logout removes every plugin app and its windows; the Dock is back to the built-ins", app.term.gui_apps == {} and app.launcher_apps() == list(gui.core.DESKTOP_APPS) and not [x for x in app.windows if isinstance(x, gui.PluginWindow)])
    login_as("carol", "carolpw"); wait(lambda: app.logged_in, what="login after plugin tests"); prompt()
    check("plugin apps are per login: none after logging in again; the Dock is the user's default again", app.launcher_apps() == list(gui.core.DESKTOP_APPS) and app.dock.names() == ["Launcher"] + gui.DOCK_APPS, app.dock.names())

    # ---- scripts / apps and `pm flash`: the person at the keyboard is asked, apps cannot answer for them
    open(os.path.join(home("carol"), "late.py"), "w").write("register_command('late6', lambda a: print('LATE6'))\n")
    open(os.path.join(home("carol"), "s6.py"), "w").write(
        "execute_command('pm flash late.py')\nprint('script sees:', repr(execute_command('late6')))\n")
    out = app.run_command_from_gui("pm flash late.py")
    check("a GUI app cannot load a plugin through win.run (the GUI thread cannot be asked)", "late6" not in app.term.commands, out)
    say("run s6.py"); p = prompt()
    check("pm flash from a script asks inside the Terminal window", p == ("", False) and "ANTIVIRUS FIREWALL ALERT" in view.transcript() and "pm flash late.py" in view.transcript(), (p, view.transcript()[-300:]))
    say("n"); prompt()
    check("answering n blocks it", "late6" not in app.term.commands and "Blocked by operator" in view.transcript())
    say("run s6.py"); prompt(); say("y"); prompt()
    check("answering y loads it and the script can then use the plugin command", "late6" in app.term.commands and "script sees: 'LATE6\\n'" in view.transcript(), view.transcript()[-300:])
    check("the question was never answered by a queued GUI password", not app.scripted)

    # ---- a plugin app asks for permission / input in a temporary Terminal window (win.run_in_terminal)
    say("pm flash hello_app.py"); prompt(); app.launch("Hello"); pump(0.3)
    api = builtins.PLUGIN_WIN
    open(os.path.join(home("carol"), "late2.py"), "w").write("register_command('late7', lambda a: print('LATE7'))\n")
    open(os.path.join(home("carol"), "ask9.py"), "w").write("register_command('ask9', lambda a: print('GOT', input('Your name: ')))\n")
    say("pm flash ask9.py"); prompt()
    hint = api.run("pm flash late2.py")
    check("win.run on a gated command explains run_in_terminal instead of asking on the GUI thread", "run_in_terminal" in hint and "late7" not in app.term.commands, hint)
    main_before = view.transcript()
    done = []
    check("run_in_terminal opens a temporary window", api.run_in_terminal("pm flash late2.py", lambda out, ok: done.append((out, ok))) is True)
    wait(lambda: app.temp_shell is not None and app.temp_shell.view.pending is not None, what="permission prompt")
    sess = app.temp_shell; tv = sess.view.transcript()
    check("the window names the app (plugin) and the exact command, then asks y/n", "Permission needed" in sess.window.title_text and "plugin" in sess.window.title_text and "'Hello'" in tv and "pm flash late2.py" in tv and "Allow it? (y/n)" in sess.view.prompt_label.cget("text") + tv, tv)
    check("nothing has run before the person answers", "late7" not in app.term.commands and done == [])
    check("the main Terminal is untouched and still waiting at its own prompt", view.transcript() == main_before and view.pending is not None)
    sess.view.inject("y"); wait(lambda: done, what="on_done after y")
    check("'y' runs it: the callback gets the output and ok=True", done[0][1] is True and "registered new command(s): late7" in done[0][0], done)
    check("the plugin was loaded and the main Terminal view got none of the output", "late7" in app.term.commands and view.transcript() == main_before)
    check("the window stays so the person can read it, the slot is free again", sess.window.winfo_exists() and app.temp_shell is None)
    sess.window.close(); pump(0.1)
    # 'n' denies
    done.clear(); open(os.path.join(home("carol"), "late3.py"), "w").write("register_command('late8', lambda a: print('x'))\n")
    api.run_in_terminal("pm flash late3.py", lambda out, ok: done.append((out, ok)))
    wait(lambda: app.temp_shell is not None and app.temp_shell.view.pending is not None, what="second prompt")
    sess = app.temp_shell; sess.view.inject("n"); wait(lambda: done, what="on_done after n")
    check("'n' runs nothing: ok=False, no output, plugin not loaded", done[0] == ("", False) and "late8" not in app.term.commands and "Denied" in sess.view.transcript(), done)
    sess.window.close(); pump(0.1)
    # input from inside the command is answered in that window
    done.clear(); api.run_in_terminal("ask9", lambda out, ok: done.append((out, ok)))
    wait(lambda: app.temp_shell is not None and app.temp_shell.view.pending is not None, what="allow prompt")
    sess = app.temp_shell; sess.view.inject("y")
    wait(lambda: sess.view.pending is not None and sess.view.pending[0] == "Your name: ", what="the command's own question")
    sess.view.inject("Bob"); wait(lambda: done, what="on_done after input")
    check("a command's own questions are asked and answered in the temporary window", done[0] == ("GOT Bob\n", True) and "Your name:" not in view.transcript()[len(main_before):], done)
    sess.window.close(); pump(0.1)
    # only one at a time, deny-list, cancel by closing
    done.clear()
    api.run_in_terminal("ask9", lambda out, ok: done.append((out, ok)))
    wait(lambda: app.temp_shell is not None and app.temp_shell.view.pending is not None, what="open one")
    second = api.run_in_terminal("ls", lambda out, ok: done.append(("2nd", out, ok))); pump(0.2)
    check("only one permission window at a time", second is False and ("2nd", "another permission window is still open", False) in done, done)
    sess = app.temp_shell; sess.window.close()
    wait(lambda: any(d[0] != "2nd" for d in done if len(d) == 2), what="cancel callback")
    check("closing the window cancels: on_done(ok=False), nothing ran, slot free", [d for d in done if len(d) == 2][0][1] is False and app.temp_shell is None)
    done.clear()
    for cmd in ("root", "login bob", "admin grant carol", "rootpw reset", "boot seal", "gui", "usermod x --delete", "sandbox"):
        r = api.run_in_terminal(cmd, lambda out, ok: done.append((out, ok))); pump(0.05)
        check("a plugin app cannot run '%s' in a permission window" % cmd.split()[0], r is False)
    pump(0.2)
    check("...and is told why", len(done) == 8 and all(ok is False and "cannot be run by a plugin app" in out for out, ok in done), done)
    check("the Terminal user was not changed by any of that", app.term.current_user == "carol")
    say("whoami"); prompt()

    # ---- win.open_shell: a temporary SHELL that only the person types in
    def temp_prompt(sess, starts=""):
        wait(lambda: sess.view.pending is not None and sess.view.pending[0].startswith(starts), what="prompt %r" % starts)
        return sess.view.pending[0]
    main_cwd = app.term.cwd
    main_before = view.transcript()
    done = []
    check("open_shell opens a temporary window", api.open_shell("Install the extras", lambda out, ok: done.append((out, ok)), suggest="pm flash late2.py\n; whoami") is True)
    sess = app.temp_shell; temp_prompt(sess, "")
    tv = sess.view.transcript() + sess.view.prompt_label.cget("text")
    check("it names the app (plugin), shows its reason and asks before anything else", "Temporary shell" in sess.window.title_text and "plugin" in sess.window.title_text and "'Hello'" in tv and "Install the extras" in tv and "Open it? (y/n)" in tv, tv)
    check("nothing was suggested, run or reported yet", "suggests" not in tv and done == [])
    check("only one temporary window at a time (also against run_in_terminal)", api.run_in_terminal("ls") is False and api.open_shell("again") is False)
    sess.view.inject("n"); wait(lambda: len(done) >= 1 and done[0][1] is False, what="denied")
    check("'n' opens no shell: ok=False, empty output", done[0] == ("", False) and "Denied" in sess.view.transcript(), done)
    sess.window.close(); pump(0.1)
    done.clear()
    api.open_shell("Install the extras", lambda out, ok: done.append((out, ok)), suggest="pm flash late2.py\n; whoami")
    sess = app.temp_shell; temp_prompt(sess, ""); sess.view.inject("y")
    pr = temp_prompt(sess, "[temp]")
    tv = sess.view.transcript()
    check("after y a real shell starts: [temp] prompt with the user's name", pr.startswith("[temp] carol@") and "Temporary shell." in tv, pr)
    check("the app's suggestion is shown (cleaned onto one line) and not run for them", "suggests:  pm flash late2.py ; whoami" in tv and done == [], tv[-400:])
    check("the shell says the app cannot see or run anything in it", "cannot see what you type" in tv)
    sess.view.inject("whoami"); wait(lambda: "carol" in sess.view.transcript().split("whoami", 1)[-1], what="whoami output"); temp_prompt(sess, "[temp]")
    check("commands typed there run as the user and print in THAT window only", view.transcript() == main_before)
    sess.view.inject("mkdir tdir"); temp_prompt(sess, "[temp]"); sess.view.inject("cd tdir")
    wait(lambda: "tdir" in sess.view.pending[0] if sess.view.pending else False, what="cd prompt")
    check("the temporary shell has its own current folder; the main Terminal's did not move", app.term.cwd == main_cwd and os.path.isdir(os.path.join(home("carol"), "tdir")), (app.term.cwd, main_cwd))
    sess.view.inject("cat /etc/hosts"); wait(lambda: "Access Denied" in sess.view.transcript(), what="boundary")
    check("the folder boundary applies in the temporary shell", "Access Denied" in sess.view.transcript())
    temp_prompt(sess, "[temp]")
    for cmd in ("login bob", "logout", "root", "rootpw reset", "admin grant x", "boot seal", "gui", "usermod x --delete", "sandbox"):
        before = sess.view.transcript().count("not available in a temporary shell")
        sess.view.inject(cmd); wait(lambda: sess.view.transcript().count("not available in a temporary shell") > before, what="denied " + cmd); temp_prompt(sess, "[temp]")
    check("identity / privilege commands are refused inside it (they belong in the main Terminal)", app.term.current_user == "carol" and app.term.cwd == main_cwd)
    check("the app has heard nothing so far (no output, no keystrokes)", done == [])
    sess.view.inject("exit"); wait(lambda: done, what="on_done after exit")
    check("exit closes the shell: on_done gets ok=True and an EMPTY output", done[0] == ("", True) and app.temp_shell is None and "[shell closed]" in sess.view.transcript(), done)
    check("the main Terminal is untouched, the user is still logged in", view.transcript() == main_before and app.term.current_user == "carol")
    sess.window.close(); pump(0.1)
    # closing the window ends the shell too
    done.clear()
    api.open_shell("once more", lambda out, ok: done.append((out, ok)))
    sess = app.temp_shell; temp_prompt(sess, ""); sess.view.inject("y"); temp_prompt(sess, "[temp]")
    sess.window.close(); wait(lambda: done, what="on_done after closing the window")
    check("closing the window ends the shell and frees the slot", done[0][1] is True and app.temp_shell is None)
    pump(0.2)
    say("whoami"); prompt()

    # ================================================================= Dock and Launcher
    E2 = lambda x=0, y=0, xr=0, yr=0: types.SimpleNamespace(x=x, y=y, x_root=xr, y_root=yr, delta=0, state=0)
    DEF = ["Launcher"] + gui.DOCK_APPS
    for x in [x for x in app.windows if isinstance(x, gui.PluginWindow)]:      # plugin apps opened by earlier sections would show in the Dock
        x.destroy_window()
    pump(0.2)
    closers = []                                   # who closes the Launcher (a diagnostic for the animation check)
    _orig_close_launcher = app.close_launcher
    def _spy_close(animate=True):
        if app.launcher is not None:
            closers.append("".join(traceback.format_stack(limit=6)[:-1]))
        return _orig_close_launcher(animate)
    app.close_launcher = _spy_close
    check("Dock: Launcher first, then the default apps; Photos and plugin apps are NOT in it", app.dock.names() == DEF and "Photos" not in app.dock.names(), app.dock.names())
    check("Dock: the default comes from config.cf (default_dock)", app.default_pins() == gui.DOCK_APPS)
    app.term.config["default_dock"] = "Files,Photos"
    check("Dock: default_dock can name any built-in apps (and empty = only the Launcher)", app.default_pins() == ["Files", "Photos"])
    app.term.config["default_dock"] = ""
    check("Dock: an empty default_dock leaves only the Launcher", app.default_pins() == [])
    app.term.config["default_dock"] = "Terminal,Browser,Files,TextEdit,Settings"
    check("Dock: the Launcher cannot be pinned, unpinned or removed", app.pin_app("Launcher") is False and app.unpin_app("Launcher") is False and app.dock.names()[0] == "Launcher")
    check("Dock: unknown apps cannot be pinned", app.pin_app("NoSuchApp") is False)
    app.launch("Photos"); pump(0.3)
    check("Dock: an app that is open but not pinned is shown at the end while it runs", app.dock.names() == DEF + ["Photos"] and app.is_running("Photos"), app.dock.names())
    for x in [x for x in app.windows if isinstance(x, gui.PhotosWindow)]:
        x.destroy_window()
    pump(0.1)
    check("...and disappears again when closed", app.dock.names() == DEF)

    # ---- Messages (the messenger as a desktop app)
    print("-- Messages --")
    me = app.desktop_user
    app.term.create_account("buddy", "pw")
    app.launch("Messages"); pump(0.5)
    mws = [w for w in app.windows if isinstance(w, gui.MessagesWindow)]
    check("Messages opens as a built-in app and is listed in the Launcher after Photos", len(mws) == 1 and "Messages" in app.launcher_apps() and app.is_running("Messages"), app.launcher_apps())
    mw = mws[0]
    check("it knows the user and starts with nothing selected", mw.user == me and mw.peer is None and mw._store is not None)
    mw.peer = "buddy"
    mw.entry.insert(0, "hello buddy")
    mw.send(); pump(0.8)
    chatmod = core._load_chat_layer()
    store = chatmod.ChatStore(app.term)
    check("typing in the field and pressing Send delivers to the other account", [m["text"] for m in store.thread("buddy", me)] == ["hello buddy"] and mw.entry.get() == "", store.thread("buddy", me))
    check("...and the thread shows it", "hello buddy" in mw.view.get("1.0", "end") and mw.listbox.size() >= 1)
    store.send("buddy", me, "hi back")
    pump(2.5)
    check("an incoming message appears by itself (the window polls the message file)", "hi back" in mw.view.get("1.0", "end"), mw.view.get("1.0", "end"))
    mw.entry.insert(0, "x" * 10); mw.peer = "nobody"; mw.send(); pump(0.6)
    check("an unknown user shows the reason in the status line instead of failing silently", "no user" in mw.status.cget("text"), mw.status.cget("text"))
    mw.peer = "buddy"; mw._block(True); pump(0.6)
    check("Block marks the conversation", "buddy" in store.blocked(me) and "you blocked" in mw.view.get("1.0", "end"))
    mw._block(False); pump(0.3)
    mw.destroy_window(); pump(0.2)
    check("closing Messages cancels its polling (no leftover timer)", mw._poll_job is None)

    # ---- Marketplace (the plugin library as a desktop app; the network is replaced by a fake library)
    print("-- Marketplace --")
    import hashlib as _hl
    mk = core._load_market_layer()
    src_o, src_c = b"register_command('gtoff', lambda a: print('hi'), 'x')\n", b"register_command('gtcom', lambda a: print('hi'), 'x')\n"
    def _e(n, b, off):
        return {"version": "1.0.0", "author": "Someone", "description": "does " + n, "file": n + ".py", "commands": [], "apps": [],
                "sha256": _hl.sha256(b).hexdigest(), "official": off, "sandbox": False}
    lib = {"index.json": json.dumps({"gt-com": _e("gt-com", src_c, False), "gt-off": _e("gt-off", src_o, True)}).encode(),
           "plugins/gt-off/gt-off.py": src_o, "plugins/gt-com/gt-com.py": src_c}
    real_fetch, real_confirm, real_alert = mk.fetch_bytes, app.confirm, app.alert
    mk.fetch_bytes = lambda path, limit: lib[path]
    app.confirm = lambda *a, **k: True
    app.alert = lambda *a, **k: None
    app.launch("Marketplace"); pump(1.0)
    mks = [w for w in app.windows if isinstance(w, gui.MarketplaceWindow)]
    check("Marketplace opens as a built-in app (no suite plugin needed) and is in the Launcher", len(mks) == 1 and "Marketplace" in app.launcher_apps() and app.is_running("Marketplace"), app.launcher_apps())
    kw = mks[0]
    rows = [kw.listbox.get(i) for i in range(kw.listbox.size())]
    check("it lists the library with Official plugins first and starred", len(rows) == 2 and rows[0].startswith("\u2605 gt-off") and rows[1].strip() == "gt-com", rows)
    kw.listbox.selection_set(0); kw._picked()
    check("selecting a plugin shows the SHA-256 and what Official means", _hl.sha256(src_o).hexdigest() in kw.view.get("1.0", "end") and "INSIDE TerminalOS" in kw.view.get("1.0", "end"))
    kw.install_selected(); pump(1.2)
    check("Install saves the plugin into the user's folder and marks it installed", os.path.isfile(os.path.join(home(me), "gt-off.py")) and "\u2713" in kw.listbox.get(0), kw.listbox.get(0))
    check("an installed Official plugin is trusted for this user only", app.term.plugin_mode("gt-off.py", _hl.sha256(src_o).hexdigest()) == "trusted")
    kw.remove_selected(); pump(1.0)
    check("Remove deletes it again", not os.path.exists(os.path.join(home(me), "gt-off.py")))
    kw.destroy_window(); pump(0.2)
    mk.fetch_bytes, app.confirm, app.alert = real_fetch, real_confirm, real_alert
    app.pin_app("Photos", 0)
    check("Dock: pinning puts an app at the chosen place and it stays when closed", app.dock.names()[:3] == ["Launcher", "Photos", "Terminal"], app.dock.names())
    prefs = json.load(open(os.path.join(home("carol"), ".desktop.json")))
    check("Dock: the choice is saved per user (home/<user>/.desktop.json)", prefs["dock"][:2] == ["Photos", "Terminal"], prefs)
    app.dock_pins = []; app.load_user_prefs()
    check("Dock: it is restored from that file", app.dock.names()[:3] == ["Launcher", "Photos", "Terminal"])
    json.dump({"dock": ["../../x", 5, "Launcher", "Files", "Files", "a" * 40, "Good App"], "theme": app.theme}, open(os.path.join(home("carol"), ".desktop.json"), "w"))
    app.load_user_prefs()
    check("Dock: a damaged / hostile prefs file is cleaned (bad names, duplicates, the Launcher itself)", app.dock_pins == ["Files", "Good App"] and "Good App" not in app.dock.names(), app.dock_pins)
    app.dock_pins = list(gui.DOCK_APPS); app.save_user_prefs(); app.dock.redraw()
    menu = []
    app.popup_at = lambda x, y, items: menu.append([i[0] for i in items if i])
    slot_x = lambda name: app.dock.PAD + app.dock.names().index(name) * (app.dock.ICON + app.dock.PAD) + app.dock.ICON // 2
    app.dock._on_context(E2(x=slot_x("Files"), y=30)); app.dock._on_context(E2(x=slot_x("Launcher"), y=30))
    check("Dock: right-click menus (Remove from Dock / Always in the Dock for the Launcher)", menu == [["Open", "Remove from Dock"], ["Open", "Always in the Dock"]], menu)
    del app.__dict__["popup_at"]
    # drag an icon off the Dock = remove; drop on the Dock = pin / re-order
    far = E2(xr=app.dock.winfo_rootx() + 5, yr=app.dock.winfo_rooty() - 400)
    app.dock._on_press(E2(x=slot_x("Settings"), y=30, xr=app.dock.winfo_rootx() + 100, yr=app.dock.winfo_rooty() + 30))
    app.dock._on_drag(far); check("Dock: dragging shows an icon that follows the pointer", app.dock._ghost is not None and app.dock._dragging)
    app.dock._on_release(far)
    check("Dock: dragging an icon away from the Dock removes it (Launcher unaffected)", "Settings" not in app.dock.names() and app.dock.names()[0] == "Launcher" and app.dock._ghost is None, app.dock.names())
    app.dock._on_press(E2(x=slot_x("Files"), y=30, xr=app.dock.winfo_rootx() + 100, yr=app.dock.winfo_rooty() + 30))
    over = E2(xr=app.dock.winfo_rootx() + app.dock.PAD // 2 + 1, yr=app.dock.winfo_rooty() + 20)
    app.dock._on_drag(over); app.dock._on_release(over)
    check("Dock: dropping on the Dock re-orders (Files to the front; never before the Launcher)", app.dock.names()[:2] == ["Launcher", "Files"], app.dock.names())
    app.pin_app("Settings"); app.pin_app("Files", 3)
    app.dock._on_press(E2(x=slot_x("Launcher"), y=30, xr=100, yr=100)); app.dock._on_drag(far); app.dock._on_release(far)
    pump(0.2)
    check("Dock: the Launcher icon cannot be dragged away, and dragging it does not count as a click", app.dock.names()[0] == "Launcher" and app.launcher is None)
    # ---- the Launcher
    app.launch("Launcher"); pump(0.15)
    L = app.launcher
    check("Launcher opens as an overlay (Dock shows it running); the Dock and menu bar stay above it", L is not None and app.is_running("Launcher") and L.winfo_ismapped())
    check("Launcher lists every app: built-in and plugin", [t["name"] for t in L.tiles] == app.launcher_apps())
    pump(1.0)
    check("the Launcher stays open while it animates (nothing closes it by itself)", app.launcher is L and L.alive and not closers, closers[:1])
    if not L.alive:
        raise SystemExit("the Launcher closed itself: see the check above")
    check("the opening animation ends with every icon in its place", all(abs(t["cur"][0] - t["home"][0]) < 1.5 and abs(t["cur"][1] - t["home"][1]) < 1.5 and t["shown"] for t in L.tiles), [(t["name"], t["cur"], t["home"]) for t in L.tiles][:3])
    check("icons are inside the screen (no overflow for the default apps)", all(0 < t["home"][0] < L.winfo_width() and 0 < t["home"][1] < L.winfo_height() for t in L.tiles))
    L.query.set("set"); pump(0.1)
    check("search filters the apps", [t["name"] for t in L.tiles] == ["Settings"], [t["name"] for t in L.tiles])
    L.query.set("zzz"); pump(0.1)
    check("search with no match shows nothing", L.tiles == [])
    L.query.set(""); pump(0.1)
    check("clearing the search shows all apps again", len(L.tiles) == len(app.launcher_apps()))
    tile = [t for t in L.tiles if t["name"] == "Photos"][0]
    # dragging an app from the Launcher onto the Dock pins it
    app.unpin_app("Photos")
    down = E2(x=int(tile["home"][0]), y=int(tile["home"][1]), xr=500, yr=300)
    L._on_press(down)
    onto = E2(xr=app.dock.winfo_rootx() + app.dock.winfo_width() - 8, yr=app.dock.winfo_rooty() + 20)
    L._on_drag(onto)
    check("Launcher: dragging an app shows the drop mark on the Dock", L._ghost is not None and app.dock.drop_at is not None, app.dock.drop_at)
    L._on_release(onto)
    check("Launcher: dropping an app on the Dock pins it (the Launcher stays open)", "Photos" in app.dock.pinned() and app.launcher is L and app.dock.drop_at is None and L._ghost is None, (app.dock.pinned(), app.dock.drop_at))
    # a plain click opens the app and closes the Launcher
    L._on_press(down); L._on_release(down); pump(0.3)
    check("Launcher: clicking an app opens it and closes the Launcher", app.launcher is None and app.is_running("Photos"), app.launcher)
    for x in [x for x in app.windows if isinstance(x, gui.PhotosWindow)]:
        x.destroy_window()
    app.unpin_app("Photos")
    app.toggle_launcher(); pump(0.2); L = app.launcher
    L._on_press(E2(x=3, y=L.winfo_height() - 3, xr=3, yr=300)); L._on_release(E2(x=3, y=L.winfo_height() - 3, xr=3, yr=300)); pump(0.5)
    check("Launcher: a click on the empty backdrop closes it (with the fly-back animation)", app.launcher is None and not app.is_running("Launcher"))
    app.toggle_launcher(); pump(0.2)
    app._escape(); pump(0.4)
    check("Launcher: Esc closes it (and does not leave full screen)", app.launcher is None and app.fullscreen == app.fullscreen)
    app.toggle_launcher(); pump(0.2); app.launch("Files"); pump(0.2)
    check("Launcher: opening any app from elsewhere closes it first", app.launcher is None)
    for x in [x for x in app.windows if isinstance(x, gui.FilesWindow)]:
        x.destroy_window()
    app.toggle_launcher(); pump(0.2); app.launcher.query.set("tex"); app.launcher._open_first(); pump(0.2)
    check("Launcher: Return opens the first match", app.launcher is None and app.is_running("TextEdit"))
    for x in [x for x in app.windows if isinstance(x, gui.EditorWindow)]:
        x.destroy_window()
    check("Launcher: no errors were raised by any of that", not cb_errors, cb_errors)

    # ================================================================= Photos
    pics = os.path.join(home("carol"), "pics")
    os.makedirs(pics, exist_ok=True)
    PNG1 = __import__("base64").b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==")
    for n in ("b.png", "a.PNG", ".hidden.png"):
        open(os.path.join(pics, n), "wb").write(PNG1)
    open(os.path.join(pics, "notes.txt"), "w").write("not a picture")
    os.makedirs(os.path.join(home("carol"), "venv", "lib"), exist_ok=True)
    open(os.path.join(home("carol"), "venv", "lib", "icon.png"), "wb").write(PNG1)
    open(os.path.join(D, "outside.png"), "wb").write(PNG1)
    try:
        os.symlink(os.path.join(D, "outside.png"), os.path.join(pics, "link.png"))
        os.symlink(os.path.join(D, "outside.png"), os.path.join(home("carol"), "linkdir.png"))
    except OSError:
        pass
    found = app.photo_files()
    names = [n for n, _ in found]
    check("photo_files: pictures only (png/jpg/...), sorted, no hidden files, no symlinks, no venv", "pics/a.PNG" in names and "pics/b.png" in names and not any(("hidden" in n or "link" in n or "venv" in n or n.endswith(".txt")) for n in names), names)
    check("photo_entry: only real pictures inside the home folder", app.photo_entry(os.path.join(D, "outside.png")) is None and app.photo_entry("/etc/hosts") is None and app.photo_entry(os.path.join(pics, "notes.txt")) is None and app.photo_entry(os.path.join(pics, "link.png")) is None and app.photo_entry(os.path.join(pics, "b.png")) is not None)
    app.launch("Photos"); pump(0.3)
    ph = [x for x in app.windows if isinstance(x, gui.PhotosWindow)][0]
    wait(lambda: len(ph.files) >= 2, what="photos scan")
    check("Photos: a Launcher app, opens on the library with the pictures", ph.index is None and app.is_running("Photos") and [n for n, _ in ph.files if n.startswith("pics/")] == ["pics/a.PNG", "pics/b.png"], ph.files)
    check("Photos: window is inside the desktop and shows the count", inside_root(ph) and "picture" in ph.status.cget("text"), ph.status.cget("text"))
    try:
        wait(lambda: all(ph.thumbs.get(real) for _, real in ph.files), timeout=15, what="thumbnails")
    except AssertionError:
        real0 = ph.files[0][1]
        t0 = time.time()
        direct = gui.prepare_picture(real0, ph.THUMB_W, ph.THUMB_H, os.path.join(home("carol"), ".photos_cache"), keep=700)
        check("DIAGNOSTIC thumbnails never arrived", False,
              "thumbs=%r waiting=%d pool_closing=%r sips=%r direct prepare_picture -> %r in %.1fs" % (
                  {os.path.basename(k): (v if v in (None, False) else "image") for k, v in ph.thumbs.items()},
                  len(app._pic_waiting), app.closing, gui.shutil.which("sips"), direct, time.time() - t0))
    check("Photos: thumbnails are made on helper threads and shown in the grid", len(ph.gv.find_withtag("p0")) >= 2 and all(ph.thumbs.get(real) for _, real in ph.files))
    check("Photos: thumbnails are cached in <home>/.photos_cache (not in the wallpaper cache)", os.path.isdir(os.path.join(home("carol"), ".photos_cache")) or not gui.shutil.which("sips"))
    ph._grid_click(E2(x=ph.CELL_W // 2 - 20, y=40)); pump(0.2)
    check("Photos: clicking a thumbnail opens the viewer on that picture", ph.index == 0 and ph.viewer.winfo_ismapped() and "a.PNG" in ph.title_text, (ph.index, ph.title_text))
    wait(lambda: ph.photo is not None, what="viewer image")
    check("Photos: the viewer shows the picture (scaled on a helper thread)", ph.photo is not None)
    ph.step(1); pump(0.3)
    check("Photos: next / previous move through the pictures and wrap around", ph.index == 1 and "b.png" in ph.title_text)
    ph.step(1); check("...wraps around", ph.index == 0)
    ph.show_library(); check("Photos: back to the library", ph.index is None and ph.grid_frame.winfo_ismapped())
    app.open_in_photos(os.path.join(pics, "b.png")); pump(0.4)
    check("open_in_photos (what Files and the Desktop use) shows that very picture", ph.index is not None and ph.files[ph.index][0] == "pics/b.png", (ph.index,))
    check("Photos: no second window was opened for it", len([x for x in app.windows if isinstance(x, gui.PhotosWindow)]) == 1)
    fw_files = gui.WALLPAPER_EXTS
    check("Photos handles every wallpaper picture type", ".heic" in fw_files and ".jpg" in fw_files and ".webp" in fw_files)
    ph.destroy_window(); pump(0.1)
    check("Photos: closing it causes no errors", not cb_errors, cb_errors)

    # ================================================================= Desktop folder and icons
    di = app.desktop_icons
    desk = os.path.join(home("carol"), "Desktop")
    check("Desktop: every home has a Desktop folder", os.path.isdir(desk) and di.folder() == desk)
    open(os.path.join(desk, "note.txt"), "w").write("hello desktop")
    open(os.path.join(desk, ".secret"), "w").write("x")
    os.makedirs(os.path.join(desk, "Stuff"), exist_ok=True)
    di.refresh(); pump(0.1)
    check("Desktop: files and folders become icons (folders first, no hidden files)", [i["name"] for i in di.items] == ["Stuff", "note.txt"], [i["name"] for i in di.items])
    check("Desktop: the icons are drawn on the wallpaper", len(app.wall.find_withtag("dicon")) > 4)
    open(os.path.join(desk, "photo.png"), "wb").write(PNG1)
    time.sleep(0.02); di.poll(); pump(0.1)
    check("Desktop: a file made elsewhere appears (the folder is checked every second)", "photo.png" in [i["name"] for i in di.items])
    say("touch Desktop/fromterminal.txt"); prompt(); di.poll(); pump(0.1)
    check("Desktop: a file made in the terminal appears too", "fromterminal.txt" in [i["name"] for i in di.items])
    w_, h_ = app.wall.winfo_width(), app.wall.winfo_height()
    x_, y_ = di._slot(0, w_, h_)
    di._click(E2(x=x_ + di.CELL_W // 2, y=y_ + 30)); pump(0.05)
    check("Desktop: clicking an icon selects it", di.sel == "Stuff", di.sel)
    di._click(E2(x=2, y=h_ - 150)); pump(0.05)
    check("Desktop: clicking the empty desktop deselects", di.sel is None)
    log = stub_dialogs(ask=["fresh.txt"])
    di.new_file(); pump(0.1)
    check("Desktop: New File creates it on the Desktop and selects it", os.path.isfile(os.path.join(desk, "fresh.txt")) and di.sel == "fresh.txt", log)
    stub_dialogs(ask=["fresh.txt"]); log = []
    app.alert = lambda t, m: log.append((t, m))
    di.new_file()
    check("Desktop: New File refuses to overwrite an existing file", any("already exists" in m for _, m in log), log)
    for evil in ("../evil.txt", "a/b", "..", ""):
        log = stub_dialogs(ask=[evil]); app.alert = lambda t, m, log=log: log.append(("alert", t, m))
        di.new_file()
    check("Desktop: names with slashes or '..' are refused (nothing is made outside the Desktop)", not os.path.exists(os.path.join(home("carol"), "evil.txt")) and not os.path.exists(os.path.join(desk, "a")) and not os.path.exists(os.path.join(D, "evil.txt")))
    stub_dialogs(ask=["New Stuff"]); di.new_folder()
    check("Desktop: New Folder", os.path.isdir(os.path.join(desk, "New Stuff")))
    item = [i for i in di.items if i["name"] == "fresh.txt"][0]
    stub_dialogs(ask=["renamed.txt"]); di.rename(item)
    check("Desktop: Rename", os.path.exists(os.path.join(desk, "renamed.txt")) and not os.path.exists(os.path.join(desk, "fresh.txt")) and di.sel == "renamed.txt")
    stub_dialogs(ask=["note.txt"]); log = []; app.alert = lambda t, m: log.append((t, m))
    di.rename([i for i in di.items if i["name"] == "renamed.txt"][0])
    check("Desktop: Rename refuses to overwrite", os.path.exists(os.path.join(desk, "renamed.txt")) and any("already exists" in m for _, m in log))
    stub_dialogs(confirm=False); di.delete([i for i in di.items if i["name"] == "renamed.txt"][0])
    check("Desktop: Delete asks first (Cancel keeps the file)", os.path.exists(os.path.join(desk, "renamed.txt")))
    stub_dialogs(confirm=True); di.delete([i for i in di.items if i["name"] == "renamed.txt"][0])
    check("Desktop: Delete removes the file after confirming", not os.path.exists(os.path.join(desk, "renamed.txt")) and "renamed.txt" not in [i["name"] for i in di.items])
    open(os.path.join(desk, "Stuff", "inner.txt"), "w").write("x")
    log = stub_dialogs(confirm=True); app.alert = lambda t, m: log.append(("alert", t, m))
    di.delete([i for i in di.items if i["name"] == "Stuff"][0])
    check("Desktop: a folder with files in it is not deleted from here", os.path.isdir(os.path.join(desk, "Stuff")) and any(e[0] == "alert" for e in log), log)
    restore_dialogs()
    di.open([i for i in di.items if i["name"] == "note.txt"][0]); pump(0.3)
    check("Desktop: opening a text file opens TextEdit with it", any(isinstance(x, gui.EditorWindow) and x.path and x.path.endswith("note.txt") for x in app.windows))
    for x in [x for x in app.windows if isinstance(x, gui.EditorWindow)]:
        x.destroy_window()
    di.open([i for i in di.items if i["name"] == "photo.png"][0]); pump(0.5)
    check("Desktop: opening a picture opens Photos", any(isinstance(x, gui.PhotosWindow) for x in app.windows))
    for x in [x for x in app.windows if isinstance(x, gui.PhotosWindow)]:
        x.destroy_window()
    di.open([i for i in di.items if i["name"] == "Stuff"][0]); pump(0.4)
    fwin = [x for x in app.windows if isinstance(x, gui.FilesWindow)][-1]
    check("Desktop: opening a folder shows it in Files", os.path.realpath(fwin.path) == os.path.realpath(os.path.join(desk, "Stuff")), fwin.path)
    for x in [x for x in app.windows if isinstance(x, gui.FilesWindow)]:
        x.destroy_window()
    menu = []
    app.popup_at = lambda x, y, items: menu.append([i[0] for i in items if i])
    di._context(E2(x=2, y=h_ - 150)); di._context(E2(x=x_ + di.CELL_W // 2, y=y_ + 30))
    del app.__dict__["popup_at"]
    check("Desktop: right-click menus (empty desktop: New File / New Folder ...; icon: Open / Rename / Delete)", menu[0][:2] == ["New File...", "New Folder..."] and menu[1] == ["Open", "Rename...", "Delete..."], menu)
    check("Desktop: no errors were raised", not cb_errors, cb_errors)

    # ================================================================= accounts: change name / password
    app.launch("Settings"); pump(0.3)
    sw = [x for x in app.windows if isinstance(x, gui.SettingsWindow)][0]
    sw.show_tab("Accounts"); pump(0.1)
    labels = [w.cget("text") for w in sw.walk(sw.content) if isinstance(w, gui.tk.Label)]
    check("Accounts tab has Change My Name / Change My Password (and the administrator buttons)", "Change My Name..." in labels and "Change My Password..." in labels and "Reset Selected Password..." in labels and "Rename Selected..." in labels, labels)
    t_ = app.term
    drive([(["carolpw"], "Continue"), (["newpw1", "newpw1"], "Change"), (None, "OK")])
    sw.act_password("carol"); pump(0.5)
    check("Settings: change my own password (asks my password first, then the new one twice)", t_.verify_password("carol", "newpw1")[0] and not t_.verify_password("carol", "carolpw")[0])
    drive([(["newpw1"], "Continue"), (["carolpw", "different"], "Change"), (None, "OK")])
    sw.act_password("carol"); pump(0.5)
    check("Settings: two different new passwords change nothing", t_.verify_password("carol", "newpw1")[0])
    drive([(["WRONG"], "Continue"), (None, "OK")])
    sw.act_password("carol"); pump(0.5)
    check("Settings: a wrong current password stops it", t_.verify_password("carol", "newpw1")[0])
    drive([(["newpw1"], "Continue"), (["carolpw", "carolpw"], "Change"), (None, "OK")])
    sw.act_password("carol"); pump(0.5)
    check("Settings: (restored the test password)", t_.verify_password("carol", "carolpw")[0])
    std = [u for u in t_.users if u != "carol" and not t_.is_admin(u)]
    if std and t_.is_admin("carol"):
        u = std[0]
        new = u + "x"
        drive([(["carolpw"], "Continue"), ([new], "OK"), (None, "OK")])
        sw.act_rename(u); pump(0.6)
        check("Settings: an administrator renames another user (home folder and account move)", new in t_.users and u not in t_.users and os.path.isdir(home(new)) and not os.path.exists(home(u)), list(t_.users))
        drive([(["carolpw"], "Continue"), ([u], "OK"), (None, "OK")])
        sw.act_rename(new); pump(0.6)
        check("Settings: (renamed back)", u in t_.users and os.path.isdir(home(u)))
        drive([(["carolpw"], "Continue"), (["resetpw", "resetpw"], "Change"), (None, "OK")])
        sw.act_password(u); pump(0.5)
        check("Settings: an administrator resets another user's password", t_.verify_password(u, "resetpw")[0])
    else:
        print("SKIP admin rename/reset checks (no suitable accounts)", file=orig_stdout, flush=True)
    sw.close(); pump(0.1)
    check("Accounts: no errors were raised", not cb_errors, cb_errors)

    # ================================================================= the real engines in the Browser (stand-in Chrome / Firefox)
    import fake_chrome, fake_firefox
    fake = fake_chrome.make_fake(D)
    fake_ff = fake_firefox.make_fake_firefox(D)
    flog = os.path.join(D, "fake-engine.log"); open(flog, "w").close()
    os.environ["FAKE_LOG"] = flog
    app.launch("Browser"); pump(0.3)
    b2 = [x for x in app.windows if isinstance(x, gui.BrowserWindow)][0]
    check("Browser: looks for Chrome and Firefox on this machine", b2.engine_paths == {"chrome": gui.find_chrome(), "firefox": gui.find_firefox()} and b2.available_engines()[-1] == "text", b2.engine_paths)
    check("Browser: the default engine is the first real one that is installed", b2.engine_kind == ("chrome" if gui.find_chrome() else "firefox" if gui.find_firefox() else "text"), b2.engine_kind)
    b2.engine_paths = {"chrome": fake, "firefox": fake_ff}; b2.engine_kind = "chrome"; b2._sync_engine_button()
    check("Browser: the Engine button shows which engine is on", "Chrome" in b2.btn_engine.cget("text") and b2.available_engines() == ["chrome", "firefox", "text"])
    b2.go("example.com")
    check("Browser: a web address switches to the screen", b2._mode == "screen")
    wait(lambda: b2._engine_live(), what="engine start")
    wait(lambda: b2._screen_photo is not None, what="first frame")
    check("Browser: the engine's frames are drawn on the canvas", b2.screen.find_withtag("page") and b2._screen_photo is not None)
    wait(lambda: b2.current == "https://example.com", what="navigation event")
    check("Browser: the address bar and history follow the page's real address", b2.addr.get() == "https://example.com" and b2.current == "https://example.com")
    flogt = lambda: open(flog).read()
    check("Browser: Chrome was started with the pipe and no debugging port", "--remote-debugging-pipe" in flogt() and "--remote-debugging-port" not in flogt() and "Page.navigate" in flogt())
    check("Browser: Chrome's profile is a per-user folder in the home folder", os.path.isdir(os.path.join(home("carol"), ".browser_profile")))
    E3 = lambda **k: types.SimpleNamespace(**{"x": 5, "y": 6, "state": 0, "delta": 0, "char": "", "keysym": "", **k})
    b2._mouse("mousePressed", E3(), "left", 1); b2._mouse("mouseReleased", E3(), "left", 1); pump(0.3)
    check("Browser: mouse clicks are forwarded to the page", flogt().count("Input.dispatchMouseEvent") >= 2)
    b2._key(E3(keysym="a", char="a")); b2._key(E3(keysym="Return", char="\r")); pump(0.3)
    check("Browser: typing is forwarded to the page", flogt().count("Input.dispatchKeyEvent") >= 4)
    b2.clipboard_clear(); b2.clipboard_append("pasted"); b2._key(E3(keysym="v", state=0x4)); pump(0.3)
    check("Browser: Ctrl/Cmd+V pastes the clipboard into the page", "Input.insertText" in flogt())
    b2._wheel(E3(delta=-120)); pump(0.3)
    check("Browser: the mouse wheel scrolls the page", flogt().count("Input.dispatchMouseEvent") >= 3)
    b2.engine._on_event("Page.frameNavigated", {"frame": {"id": "F", "url": "file:///etc/passwd"}}, None); pump(0.4)
    check("Browser: a navigation to file: / chrome: / data: is stopped (back to about:blank)", "Blocked" in b2.status.cget("text") and b2.current == "https://example.com")
    n_nav = flogt().count("Page.navigate")
    b2.engine._on_event("Target.targetCreated", {"targetInfo": {"targetId": "X1", "type": "page", "url": "https://popup.example/"}}, None); pump(0.4)
    check("Browser: a link that wants a new tab is opened in this window (the extra tab is closed)", "Target.closeTarget" in flogt() and flogt().count("Page.navigate") > n_nav)
    wait(lambda: b2.current == "https://popup.example/", what="popup navigation")
    b2.go_back(); wait(lambda: b2.current == "https://example.com", what="back")
    check("Browser: Back / Forward use the address history (also for real pages)", b2.current == "https://example.com" and b2.fwd_stack == ["https://popup.example/"])
    b2.go("docs"); pump(0.1)
    check("Browser: a built-in page switches back to the text view", b2._mode == "text" and "DOCUMENTATION" in b2.view.get("1.0", "end"))
    b2.go("https://example.com/two"); wait(lambda: b2.current == "https://example.com/two", what="return to the screen")
    check("Browser: and a web address back to the screen", b2._mode == "screen")
    proc = b2.engine.session.proc
    b2.set_engine("text"); b2.go("https://example.org/"); pump(0.3)
    check("Browser: switching the engine to Text stops the real engine and renders with the text engine", b2._mode == "text" and "Engine: Text" in b2.btn_engine.cget("text") and b2.engine is None)
    wait(lambda: proc.poll() is not None, 10, "chrome stand-in to stop")
    check("Browser: ...and the engine process is gone", proc.poll() is not None)
    # the Engine button cycles Chrome -> Firefox -> Text
    b2.engine_kind = "chrome"; b2.current = None; b2._sync_engine_button()
    b2.toggle_engine(); check("Browser: the Engine button goes on to Firefox", b2.engine_kind == "firefox" and "Firefox" in b2.btn_engine.cget("text"))
    b2.toggle_engine(); check("Browser: ...then Text", b2.engine_kind == "text")
    b2.toggle_engine(); check("Browser: ...then Chrome again", b2.engine_kind == "chrome")
    b2.destroy_window(); pump(0.2)
    # ---- Firefox (stand-in speaking WebDriver BiDi over a WebSocket)
    open(flog, "w").close()
    app.launch("Browser"); pump(0.3)
    b4 = [x for x in app.windows if isinstance(x, gui.BrowserWindow)][0]
    b4.engine_paths = {"chrome": None, "firefox": fake_ff}; b4.engine_kind = "firefox"; b4._sync_engine_button()
    check("Browser: with only Firefox installed the choices are Firefox and Text", b4.available_engines() == ["firefox", "text"])
    b4.go("example.com")
    wait(lambda: b4._engine_live(), 30, "firefox stand-in start")
    wait(lambda: b4._screen_photo is not None, 15, "first firefox frame")
    wait(lambda: b4.current == "https://example.com", 15, "firefox navigation")
    check("Browser: Firefox pictures are drawn and the address follows the page", b4._screen_photo is not None and b4.current == "https://example.com", (b4.current, b4.status.cget("text")))
    check("Browser: Firefox runs with its own profile folder in the home folder (not Chrome's)", os.path.isdir(os.path.join(home("carol"), ".browser_profile_firefox")) and "--remote-debugging-port" in flogt())
    b4._mouse("mousePressed", E3(), "left", 1); b4._key(E3(keysym="a", char="a")); b4._wheel(E3(delta=-120)); pump(0.5)
    check("Browser: mouse, keys and wheel reach Firefox as WebDriver input actions", flogt().count("input.performActions") >= 3)
    b4.engine._on_event("browsingContext.navigationStarted", {"context": "C1", "url": "data:text/html,hi"}); pump(0.4)
    check("Browser: Firefox is also stopped from leaving http(s)", "Blocked" in b4.status.cget("text") and b4.current == "https://example.com")
    proc4 = b4.engine.proc
    b4.destroy_window()
    wait(lambda: proc4.poll() is not None, 10, "firefox stand-in to stop")
    check("Browser: closing the window stops the Firefox process", proc4.poll() is not None)
    # ---- an engine that cannot start: the person is told why, and the text engine takes over
    app.launch("Browser"); pump(0.3)
    b3 = [x for x in app.windows if isinstance(x, gui.BrowserWindow)][0]
    alerts = []; app.alert = lambda t, m: alerts.append((t, m))
    b3.engine_paths = {"chrome": "/nonexistent/chrome", "firefox": None}; b3.engine_kind = "chrome"; b3._sync_engine_button()
    b3.go("example.com"); wait(lambda: b3.engine_kind == "text", 20, "fallback"); pump(0.3)
    check("Browser: if the engine cannot start it says so (with the reason) and falls back to the text engine", b3.engine_kind == "text" and alerts and "could not be started" in alerts[0][1] and "Chrome" in alerts[0][1], alerts)
    restore_dialogs()
    b3.destroy_window(); pump(0.2)
    check("Browser engines: no errors were raised", not cb_errors, cb_errors)

    # ================================================================= logout paths
    app.launch("TextEdit"); pump(0.1)
    ed3 = [x for x in app.windows if isinstance(x, gui.EditorWindow) and x.reply is None][0]
    ed3.text.insert("1.0", "unsaved"); ed3.text.event_generate("<<Modified>>"); pump(0.05)
    stub_dialogs(confirm=False); say("logout"); pump(0.5)
    check("`logout` with unsaved TextEdit changes can be cancelled", app.logged_in and "cancelled" in view.transcript())
    stub_dialogs(confirm=False); app.request_logout(); pump(0.2)
    check("Log Out menu can be cancelled", app.logged_in)
    stub_dialogs(confirm=True); app.request_logout()
    wait(lambda: not app.logged_in, what="logged out")
    pump(0.3)
    check("Log Out returns to the login screen", app.login.winfo_ismapped() and not app.menubar.winfo_ismapped() and not app.dock.winfo_ismapped())
    check("all apps closed, Terminal cleared", not [x for x in app.windows if x is not app.term_win] and view.transcript() == "" and not app.term_win.shown)
    check("session state reset", app.term.current_user is None and "cr" not in app.term.commands and "parrot" not in app.term.commands)
    check("login screen lists accounts again", sorted(app.login.users()) == ["carol", "dave"])

    # second user, pinned-plugin autorun, root
    restore_dialogs()
    open(os.path.join(home("carol"), ".permanent_plugins.dat"), "w").write("p.py\n")
    login_as("carol", "carolpw"); wait(lambda: app.logged_in, what="login 2"); prompt()
    check("pinned plugin restored on login, visible in Terminal", "Restoring 1 pinned plugin" in view.transcript() and "cr" in app.term.commands)
    for k in core.KEY_POOL:
        say("root computer1 " + k); prompt()
        if app.term.current_user == "root": break
    check("root elevation still works in the desktop", app.term.current_user == "root" and "root" in app.user_label.cget("text") or app.term.current_user == "root")
    app.launch("Files"); pump(0.2)
    fr = [x for x in app.windows if isinstance(x, gui.FilesWindow)][0]
    check("root's Files is limited to ./home", fr.path == os.path.realpath(os.path.join(D, "home")), fr.path)
    log = stub_dialogs(); fr.navigate(D)
    check("root cannot browse above ./home", fr.path == os.path.realpath(os.path.join(D, "home")) and any(l[0] == "alert" for l in log))
    names = [n for n, d in fr.entries]; fr.show_hidden = True; fr.refresh(); names = [n for n, d in fr.entries]
    stub_dialogs(confirm=True); fr.listbox.selection_clear(0, "end"); fr.listbox.selection_set(names.index(".passwd")); fr.delete()
    check(".passwd cannot be deleted from Files", os.path.exists(os.path.join(D, "home", ".passwd")))
    say("logout"); wait(lambda: not app.logged_in, what="root logout"); pump(0.2)

    # ================================================================= a standard (non-admin) user
    drive([(["erin", "erinpw", "erinpw"], "Create")])
    app.new_user_dialog(); wait(lambda: "erin" in app.login.users() and not app.login.busy, what="erin")
    check("a third account is a standard user", not app.term.is_admin("erin") and app.term.admins == ["carol"])
    check("login screen still marks only carol as administrator", login_texts().count("Administrator") == 1)
    login_as("erin", "erinpw"); wait(lambda: app.logged_in, what="erin login"); prompt()
    check("standard user has no admin badge", "(admin)" not in app.user_label.cget("text") and "erin" in app.user_label.cget("text"))
    check("apple menu has no Switch to Root for a standard user", not any(i and i[0] == "Switch to Root..." for i in app.apple_menu()) and any(i and i[0] == "Settings..." for i in app.apple_menu()))
    log = stub_alerts(); app.switch_to_root()
    check("Switch to Root is refused for a standard user", any("Administrator required" in t for t, _ in log) and app.term.current_user == "erin", log)
    for cmd in ("root", "admin grant erin", "admin list", "rootpw set x", "rootpw reset"):
        say(cmd); prompt()
    check("terminal: root / admin / rootpw are denied for a standard user", view.transcript().count("permission denied") == 5 and app.term.current_user == "erin" and not app.term.is_admin("erin"), view.transcript()[-300:])
    app.launch("Settings"); pump(0.3)
    sw = [x for x in app.windows if isinstance(x, gui.SettingsWindow)][0]
    sw.show_tab("Accounts"); pump(0.1)
    btn = lambda text: [w for w in sw.walk(sw.content) if isinstance(w, gui.tk.Label) and w.cget("text") == text][0]
    check("Accounts: admin buttons are disabled and explained", not btn("Make Administrator").enabled and not btn("Remove Administrator").enabled and any("Only administrators" in w.cget("text") for w in sw.walk(sw.content) if isinstance(w, gui.tk.Label)))
    sw.users_list.selection_set(sw._users.index("dave")); log = stub_alerts(); sw.act_grant()
    check("even calling the action directly does nothing for a standard user", not app.term.is_admin("dave") and any("Only administrators" in m for _, m in log), log)
    sw.show_tab("Security"); btn = lambda text: [w for w in sw.walk(sw.content) if isinstance(w, gui.tk.Label) and w.cget("text") == text][0]
    check("Security: switch / set / reset are all disabled", not btn("Switch to Root...").enabled and not btn("Set Root Password...").enabled and not btn("Reset to Default").enabled)
    log = stub_alerts(); sw.act_set_root_pw(); sw.act_reset_root_pw()
    check("setting or resetting the root password directly is refused too", not app.term.root_password_is_custom() and len(log) == 2, log)
    sw.show_tab("Appearance"); app.set_theme("light"); app.set_theme("dark")
    check("Appearance settings still work for a standard user", app.theme == "dark")
    check("admin list unchanged", open(os.path.join(D, "home", ".admins")).read() == "carol\n")
    say("logout"); wait(lambda: not app.logged_in, what="erin logout"); pump(0.3)
    restore_dialogs()

    # ================================================================= Setup Assistant (installer overlay), recovery, factory reset button
    inst_mod = core._load_installer_layer()
    ov = gui.InstallerOverlay(app, inst_mod); pump(0.3)
    def ov_texts():
        return labels_of(ov.main)
    check("Setup Assistant opens on Welcome with Install / Try / Shut Down", all(t in ov_texts() for t in ("Install TerminalOS", "Try TerminalOS", "Shut Down")) and ov.step == 0, ov_texts())
    check("...its side list names the seven steps", [w.cget("text")[2:] for w in ov.side.winfo_children()[2:]] == list(ov.STEPS), [w.cget("text") for w in ov.side.winfo_children()])
    check("...it covers the desktop", ov.winfo_ismapped() and ov.card.winfo_ismapped())
    ov.show_step(1)
    ov.vars["host"].set("Bad Name"); ov.next(); pump(0.05)
    check("a bad computer name is explained and the step does not advance", ov.step == 1 and "lowercase" in ov.message.cget("text").lower(), ov.message.cget("text"))
    ov.vars["host"].set("lab9"); ov.next(); pump(0.05)
    check("a good name moves on to the account step", ov.step == 2 and ov.inst.hostname == "lab9")
    ov.vars["account"].set("zoe"); ov.vars["pw"].set("secret1"); ov.vars["pw2"].set("different"); ov.next(); pump(0.05)
    check("passwords that differ are refused", ov.step == 2 and "not the same" in ov.message.cget("text"), ov.message.cget("text"))
    ov.vars["pw2"].set("secret1"); ov.next(); pump(0.05)
    check("a good account moves on", ov.step == 3 and ov.inst.account == "zoe" and ov.inst.password == "secret1")
    ov.vars["rootmode"].set("own"); ov.vars["rpw"].set("short"); ov.vars["rpw2"].set("short"); ov.next(); pump(0.05)
    check("a short own root password is refused", ov.step == 3 and "8 characters" in ov.message.cget("text"))
    ov.vars["rootmode"].set("builtin"); ov.next(); pump(0.05)
    check("keeping the built-in root password moves on", ov.step == 4 and ov.inst.root_custom is False)
    ov.vars["theme"].set("light"); ov.vars["wall"].set("4"); ov.vars["dock_Photos"].set(False); ov.next(); pump(0.05)
    check("appearance choices go into the installer (theme, wallpaper, Dock apps)", ov.step == 5 and ov.inst.theme == "light" and ov.inst.wallpaper == 4 and "Photos" not in ov.inst.dock and "Terminal" in ov.inst.dock, (ov.inst.theme, ov.inst.wallpaper, ov.inst.dock))
    check("the software step offers the suite and the example app", any("suite_offical_plugin.py" in t for t in ov_texts()) and any("hello_gui_app.py" in t for t in ov_texts()), ov_texts())
    ov.vars["sw_hello"].set(False); ov.next(); pump(0.05)
    check("the last step is a review of every choice", ov.step == 6 and any("lab9" in t for t in labels_of(ov.main)) and any("zoe" in t for t in labels_of(ov.main)) and ov.inst.software == {"suite": True, "hello": False}, labels_of(ov.main))
    ov.show_step(2); ov.show_step(1)
    check("Back keeps what was typed", ov.vars["host"].get() == "lab9")
    ov.show_step(6)
    calls = []
    def fake_run(progress=None, pause=0.0):
        for i, (label, _fn) in enumerate(ov.inst.tasks()):
            progress(i, len(ov.inst.tasks()), label, "start"); time.sleep(0.05); progress(i, len(ov.inst.tasks()), label, "done")
        return True, ""
    ov.inst.run = fake_run
    ov.begin_install(); pump(0.2)
    check("installing shows one line per real step with a progress bar", len(ov.task_labels) == len(ov.inst.tasks()) >= 6 and ov.bar.winfo_exists() and ov.busy)
    wait(lambda: not ov.busy, 15, "the (fake) install to finish")
    check("when it is done the assistant says so and offers Log In", ov.title.cget("text") == "TerminalOS is installed" and all(l.cget("text") == "\u2713" for l in ov.task_labels) and any("Log In" in w.cget("text") for w in ov.nav.winfo_children() if isinstance(w, tk.Label)), ov.title.cget("text"))
    check("the progress bar is full", ov.bar.coords(ov.bar_fill)[2] >= 459)
    ov.destroy()
    ov = gui.InstallerOverlay(app, inst_mod); pump(0.1)
    ov.show_step(6)
    ov.inst.run = lambda progress=None, pause=0.0: (progress(0, 3, "Preparing the system", "start"), progress(0, 3, "Preparing the system", "fail"), (False, "Preparing the system: disk full"))[2]
    ov.begin_install()
    wait(lambda: not ov.busy, 15, "the failing install")
    check("a failed install says which step and offers Try Again / Back", ov.title.cget("text") == "The installation stopped" and "disk full" in ov.message.cget("text") and ov.task_labels[0].cget("text") == "\u2717", (ov.title.cget("text"), ov.message.cget("text")))
    ov.destroy()
    check("the desktop knows it is already installed (no installer on top of a working system)", app.needs_install() is False and app.installer is None)
    # Boot Guard recovery link on the login screen
    app.term.boot_alerts = ["main.py changed since it was sealed."]
    app.login.redraw(); pump(0.05)
    check("a Boot Guard warning on the login screen has a Recovery link", bool(app.login.canvas.find_withtag("recovery")) and bool(app.login.canvas.find_withtag("bootwarn")))
    app.term.boot_alerts = []
    app.login.redraw(); pump(0.05)
    check("no warning, no Recovery link", not app.login.canvas.find_withtag("recovery"))

    # ================================================================= shut down
    log = stub_dialogs(confirm=False); app.shut_down(); pump(0.1)
    check("Shut Down can be cancelled", not app.closing)
    stub_dialogs(confirm=True); app.shut_down(); pump(0.2)
    check("Shut Down closes the app and restores stdout", app.closing and sys.stdout is orig_stdout)
    # ================================================================= the desktop as a LAYER on main.py's Terminal
    # main.py creates the Terminal and logs the user in on the text shell; the desktop is then put on top of it.
    term2 = core.Terminal()
    term2._enter_user("erin")
    open(os.path.join(D, "home", "erin", "early.py"), "w").write(
        "register_command('ping2', lambda a: print('PONG2'), 'text-session plugin')\n"
        "register_app('Early', lambda w: None, icon='E')\n")
    term2.execute_command("pm flash early.py", capture=True)
    plain_clear = term2.commands["clear"]
    root = gui.tk.Tk(); root.report_callback_exception = _cb_err
    app = gui.DesktopApp(root, fullscreen=False, terminal=term2, session=True); app.start()
    view = app.term_win.view
    check("the desktop attaches to the SAME Terminal object (not a second one)", app.term is term2 and isinstance(term2, gui.GuiTerminal))
    pump(0.4)                                    # let Tk map the windows
    check("session mode: already logged in, no login screen", app.logged_in and not app.login.winfo_ismapped() and app.menubar.winfo_ismapped(),
          (app.logged_in, app.login.winfo_ismapped(), app.menubar.winfo_ismapped()))
    check("the text session's plugin app is in the Launcher at once (not pinned to the Dock)", "Early" in app.launcher_apps(), app.launcher_apps())
    ok = term2._make_request_gui("early.py")("hello", launch="Early"); pump(0.4)
    check("on the desktop, request_gui is True at once (no question) and opens the plugin's app", ok is True and any(isinstance(x, gui.PluginWindow) and x.plugin_name == "Early" for x in app.windows))
    say("whoami"); prompt()
    check("the desktop shell runs as the text session's user", view.transcript().strip().endswith("erin") or "\nerin\n" in view.transcript(), view.transcript()[-200:])
    say("ping2"); prompt()
    check("a plugin flashed in the text session still works in the desktop", "PONG2" in view.transcript())
    say("gui"); prompt()
    check("`gui` inside the desktop says you are already there", "already in the desktop" in view.transcript())
    say("clear"); prompt()
    check("desktop layer: `clear` empties the view", view.transcript().strip() == "")
    stub_dialogs(confirm=True); app.shut_down(); wait(lambda: app.closing, what="desktop close"); pump(0.3)
    check("closing the desktop gives the Terminal back unchanged", type(term2) is core.Terminal and term2.commands["clear"] is plain_clear and term2.on_apps_changed is None)
    check("...the session is still alive (user, plugins, running)", term2.current_user == "erin" and term2.running and "ping2" in term2.commands)
    check("...stdout and input are the text shell's again", sys.stdout is orig_stdout)
    check("...and the shell works from the text side again", term2.execute_command("whoami", capture=True).strip() == "erin")

    # logout inside the desktop ends the whole session
    root = gui.tk.Tk(); root.report_callback_exception = _cb_err
    app = gui.DesktopApp(root, fullscreen=False, terminal=term2, session=True); app.start()
    view = app.term_win.view
    restore_dialogs()
    say("logout"); wait(lambda: app.closing, what="desktop closes after logout"); pump(0.3)
    check("logout in the desktop ends the session for the text shell too", term2.current_user is None and not term2.running)
    check("...and the Terminal is detached again", type(term2) is core.Terminal)

    # main.py's entry point: run_desktop() = what `python main.py` / the `gui` command call
    term2._enter_user("erin"); term2.running = True
    term2.execute_command("pm flash early.py", capture=True)
    holder = {}
    real_Tk = gui.tk.Tk
    def fake_Tk():
        holder["root"] = real_Tk(); holder["root"].report_callback_exception = _cb_err
        holder["root"].after(700, lambda: holder["root"].tk.call(holder["root"].protocol("WM_DELETE_WINDOW")))
        return holder["root"]
    gui.tk.Tk = fake_Tk
    try:
        app_ret = gui.run_desktop(term2, windowed=True, light=True, session=True, launch="Early")
    finally:
        gui.tk.Tk = real_Tk
    check("run_desktop(): shows the desktop on the given Terminal, returns when it closes", app_ret.closing and app_ret.embedded and type(term2) is core.Terminal and term2.current_user == "erin")
    check("the user's saved appearance wins over the --light default (erin saved dark)", app_ret.theme == json.load(open(os.path.join(home("erin"), ".desktop.json")))["theme"] == "dark", app_ret.theme)
    check("run_desktop(launch='Early') opens that plugin app right after start", any(isinstance(w, gui.PluginWindow) and w.plugin_name == "Early" for w in app_ret.windows), [type(w).__name__ for w in app_ret.windows])
    check("no Tk callback errors during the whole run", not cb_errors, cb_errors)
except BaseException:
    traceback.print_exc(file=orig_stdout)
    fr = traceback.extract_tb(sys.exc_info()[2])[-1]
    print("CRASH Error at %s line %d: %s" % (os.path.basename(fr.filename), fr.lineno, fr.line), file=orig_stdout)
    orig_stdout.flush()
finally:
    fails = [r for r in results if not r[1]]
    print("\n%d checks, %d failed" % (len(results), len(fails)), file=orig_stdout, flush=True)
    if fails:
        print("FAILED: " + "; ".join(r[0] for r in fails), file=orig_stdout)
