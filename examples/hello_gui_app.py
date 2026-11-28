# examples/hello_gui_app.py - a minimal GUI app for the TerminalOS desktop (python main.py --gui, or the `gui` command).
#
# Try it:   copy this file into your home folder (home/<you>/), then in the Terminal window:
#               pm flash hello_gui_app.py
# An orange "Hello" icon appears in the Launcher (first Dock icon, or F4); the person can drag it onto the Dock. It has
# a small white corner mark: that is how you tell a plugin app from a built-in one. It lasts until you log out; `pm pin hello_gui_app.py` brings it back
# at every login.
#
# register_app(name, builder, icon=None, color=None, size=None)
#   builder(win) is called each time the app is opened, on the GUI thread. Fill win.frame, return fast.
import tkinter as tk


def build(win):
    count = tk.IntVar(value=0)
    widgets = []                                   # (widget, role) so we can restyle on dark/light change

    def make(kind, **kw):
        w = kind(win.frame, **kw)
        return w

    heading = make(tk.Label, text="Hello, %s!" % win.user, font=("Helvetica", 22, "bold"))
    heading.pack(pady=(26, 4))
    role = make(tk.Label, text="administrator" if win.is_admin else "standard user", font=("Helvetica", 12))
    role.pack()
    clicks = make(tk.Label, textvariable=count, font=("Helvetica", 40, "bold"))
    clicks.pack(pady=10)
    # tk.Label (not tk.Button) so the colours work on macOS
    button = make(tk.Label, text="Click me", padx=16, pady=6, cursor="hand2", font=("Helvetica", 13, "bold"))
    button.bind("<Button-1>", lambda e: count.set(count.get() + 1))
    button.pack()
    files = make(tk.Label, text="your files:\n" + (win.run("ls").strip() or "(none)"), justify="left",
                 font=win.mono_font)
    files.pack(pady=18)

    def restyle():                                 # colours follow the appearance (dark / light)
        t = win.theme
        for w in (heading, clicks):
            w.configure(bg=t["panel"], fg=t["panel_fg"])
        for w in (role, files):
            w.configure(bg=t["panel"], fg=t["sub_fg"])
        button.configure(bg=t["accent"], fg=t["accent_fg"])

    restyle()
    win.on_theme_change(restyle)
    win.set_menus([("Hello", [("Reset counter", lambda: count.set(0)), None, ("Close", win.close)])])


register_app("Hello", build, icon="\U0001F44B", color="#ff9f0a", size=(460, 360))
