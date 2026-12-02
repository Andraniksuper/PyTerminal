"""installer.py - the TerminalOS installer. First-run setup of a fresh system, in text and in the desktop.

A layer on top of main.py (like gui.py and host.py). It runs when nothing is installed yet (home/ has no accounts):
    text mode      Terminal.boot_sequence() -> run_text(term)
    desktop        DesktopApp shows InstallerOverlay (gui.py), which drives the same Installer class

What an install does, in order (each step is real; nothing here is a progress-bar show):
    1 prepare      the home folder is there and writable
    2 account      the first account: it becomes the default administrator
    3 root         (optional) your own root password; otherwise the built-in one stays
    4 settings     theme, wallpaper and Dock go into config.cf
    5 software     (optional) the official suite and the example GUI app are copied into your home folder
    6 seal         Boot Guard records the boot code, config.cf and the privilege files as trusted
    7 finish       the computer name is saved (home/.system.json) and a Welcome note is left on your Desktop
Reinstalling = `factory reset` (default administrator), which moves home/ to a backup folder first.
"""
import getpass
import json
import os
import re
import shutil
import sys
import time

import main as core

OPTIONAL_DIR = "optional"                  # next to main.py: software the installer can copy into the new account
OPTIONAL_SOFTWARE = (("suite", "suite_offical_plugin.py", "The official suite: 16 commands (sysinfo, top, calc, cal, clock, "
                                                          "msg, inbox, chatwatch, fortune, cowsay, matrix, snake, tetris, backup, restore, schedule) "
                                                          "and 7 apps (Calculator, Clock, Notes, Activity Monitor, Snake, Hacking Lab, Chat Peek)"),
                     ("hello", "hello_gui_app.py", "A small example GUI app, to learn from"))
HOSTNAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,23}$")
MIN_PASSWORD = 4
WALLPAPER_COUNT = 16
WELCOME_NOTE = """Welcome to TerminalOS!

A few things to try:
  * Open the Launcher (the first icon in the Dock, or F4) to see every app. Drag an app onto the Dock to keep it there.
  * In the Terminal: type  help  to see the commands, and  commands list  to choose which plugin commands you want.
  * Settings > Appearance changes the wallpaper and the look; Settings > Commands switches plugin commands on and off.
  * Put pictures in your wallpapers folder, then open Photos.
  * The Desktop folder is this very folder: files and folders you put here show up as icons.

Have fun, and ask your administrator before you change the system.
"""


class InstallError(Exception):
    pass


class Installer:
    """All the choices of one installation and the work of carrying them out. No input(), no print(), no Tk:
    the text installer (run_text) and the desktop assistant (gui.py) both just collect values and call run()."""

    def __init__(self, term):
        self.term = term
        self.code_dir = os.path.dirname(os.path.abspath(core.__file__))
        self.hostname = "terminal"
        self.account = ""
        self.password = ""
        self.root_custom = False
        self.root_password = ""
        self.theme = "dark"
        self.wallpaper = 0
        default = [n for n in str(term.config.get("default_dock", "")).split(",") if n in core.DESKTOP_APPS]
        self.dock = default
        self.software = {key: True for key, _, _ in OPTIONAL_SOFTWARE}
        self.done = False

    # ------------------------------------------------------------------ validation (each returns "" or the reason)
    @staticmethod
    def check_hostname(name):
        if not HOSTNAME_RE.match(str(name)):
            return "Use 1-24 lowercase letters, digits or '-', starting with a letter."
        return ""

    def check_account(self, name, pw, pw2):
        name = str(name).strip()
        if not self.term._new_username_ok(name) or name.lower() == "root":
            return f"The user name must be lowercase ASCII letters and digits, at most {core.MAX_USERNAME_LEN}, and not 'root'."
        if len(pw) < MIN_PASSWORD:
            return f"The password needs at least {MIN_PASSWORD} characters."
        if pw.lower() == name.lower():
            return "The password must not be the same as the user name."
        if pw != pw2:
            return "The two passwords are not the same."
        return ""

    @staticmethod
    def check_root(pw, pw2):
        if len(pw) < 8:
            return "A root password needs at least 8 characters."
        if pw != pw2:
            return "The two passwords are not the same."
        return ""

    @staticmethod
    def check_dock(names):
        bad = [n for n in names if n not in core.DESKTOP_APPS]
        return ("Unknown app: " + ", ".join(bad)) if bad else ""

    def available_software(self):
        """[(key, file, description)] of the optional software that is really there to copy."""
        return [(k, f, d) for k, f, d in OPTIONAL_SOFTWARE if os.path.isfile(os.path.join(self.code_dir, OPTIONAL_DIR, f))]

    def summary(self):
        rows = [("Computer name", self.hostname), ("Your account", f"{self.account}  (administrator)"),
                ("Root password", "your own" if self.root_custom else "built-in (unchanged)"),
                ("Appearance", f"{self.theme}, wallpaper {self.wallpaper}"),
                ("Dock", ", ".join(self.dock) or "only the Launcher")]
        chosen = [f for k, f, _ in self.available_software() if self.software.get(k)]
        rows.append(("Software", ", ".join(chosen) or "none"))
        return rows

    # ------------------------------------------------------------------ doing it
    def tasks(self):
        out = [("Preparing the system", self._t_prepare), ("Creating your account", self._t_account)]
        if self.root_custom:
            out.append(("Setting the root password", self._t_root))
        out.append(("Writing your settings", self._t_settings))
        if any(self.software.get(k) for k, _, _ in self.available_software()):
            out.append(("Installing software", self._t_software))
        out += [("Sealing the system (Boot Guard)", self._t_seal), ("Finishing up", self._t_finish)]
        return out

    def run(self, progress=None, pause=0.0):
        """Carry the installation out. progress(index, total, label, state) with state 'start' | 'done' | 'fail'.
        Returns (ok, message). Never raises for an expected problem."""
        term = self.term
        if term.live or term.remote:
            return False, "Installing is not possible from here."
        if term.users and not (self.account and self.account in term.users):
            return False, "This computer is already installed."
        error = (self.check_hostname(self.hostname) or self.check_account(self.account, self.password, self.password)
                 or (self.check_root(self.root_password, self.root_password) if self.root_custom else "")
                 or self.check_dock(self.dock))
        if error:
            return False, error
        tasks = self.tasks()
        for i, (label, fn) in enumerate(tasks):
            if progress:
                progress(i, len(tasks), label, "start")
            try:
                fn()
            except InstallError as e:
                if progress:
                    progress(i, len(tasks), label, "fail")
                return False, f"{label}: {e}"
            except OSError as e:
                if progress:
                    progress(i, len(tasks), label, "fail")
                return False, f"{label}: {e.strerror or e}"
            if progress:
                progress(i, len(tasks), label, "done")
            if pause:
                time.sleep(pause)
        self.done = True
        return True, ""

    # ---- the tasks
    def _t_prepare(self):
        home = self.term.home_root
        os.makedirs(home, exist_ok=True)
        probe = os.path.join(home, ".install-probe")
        with open(probe, "w", encoding="utf-8") as f:
            f.write("ok")
        os.remove(probe)

    def _t_account(self):
        term = self.term
        if self.account in term.users:                                # a retry after a later step failed
            ok, _ = term.verify_password(self.account, self.password)
            if not ok:
                raise InstallError("that account already exists with another password")
            return
        ok, message = term.create_account(self.account, self.password)
        if not ok:
            raise InstallError(message)

    def _t_root(self):
        ok, message = self.term.set_root_password(self.root_password)
        if not ok:
            raise InstallError(message)

    def _t_settings(self):
        term = self.term
        values = {"default_theme": self.theme, "default_wallpaper": str(self.wallpaper % WALLPAPER_COUNT),
                  "default_dock": ",".join(self.dock)}
        path = term._config_path()
        text = term._read_text_or_none(path)
        if text is None:
            text = "# TerminalOS settings (written by the installer). See `config list`.\n"
        for key, value in values.items():
            ok, parsed = core.config_value(key, value)
            if not ok:
                raise InstallError(f"{key}: {parsed}")
            text = core.config_with(text, key, str(parsed).lower() if isinstance(parsed, bool) else parsed)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def _t_software(self):
        home = self.term._user_home(self.account)
        for key, filename, _ in self.available_software():
            if self.software.get(key):
                shutil.copyfile(os.path.join(self.code_dir, OPTIONAL_DIR, filename), os.path.join(home, filename))

    def _t_seal(self):
        if not self.term.boot_seal("the installer"):
            raise InstallError("could not write the Boot Guard seal")

    def _t_finish(self):
        term = self.term
        data = {"hostname": self.hostname, "installed": time.strftime("%Y-%m-%d %H:%M:%S"), "version": 1}
        path = os.path.join(term.home_root, core.SYSTEM_FILE)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        term.system_name = self.hostname
        term.hostname = self.hostname
        desk = os.path.join(term._user_home(self.account), core.DESKTOP_DIR)
        os.makedirs(desk, exist_ok=True)
        note = os.path.join(desk, "Welcome.txt")
        if not os.path.exists(note):
            with open(note, "w", encoding="utf-8") as f:
                f.write(WELCOME_NOTE)
        term._boot_log("installed", f"computer '{self.hostname}', first account '{self.account}'")


# ====================================================================================== text installer
class _Back(Exception):
    pass


class _Cancel(Exception):
    pass


def _secret(prompt):
    if sys.stdin.isatty():
        try:
            return getpass.getpass(prompt)
        except (EOFError, KeyboardInterrupt):
            raise
    return input(prompt)


def _ask(prompt, default=None, secret=False):
    """One answer. '<' goes back one question, 'q!' cancels the whole installation."""
    suffix = f" [{default}]" if default not in (None, "") else ""
    text = (_secret if secret else input)(f"{prompt}{suffix}: ")
    text = text.strip() if not secret else text
    if text == "<":
        raise _Back()
    if text.lower() == "q!":
        raise _Cancel()
    return text if text != "" or default is None else default


def _yes(prompt, default=True):
    while True:
        answer = _ask(prompt + (" [Y/n]" if default else " [y/N]"), "").lower()
        if answer == "":
            return default
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print("Please answer y or n.")


def _bar(i, total, width=24):
    done = int(width * (i + 1) / float(total))
    return "[" + "#" * done + "-" * (width - done) + "]"


def run_text(term):
    """The text-mode setup menu. Returns 'installed', 'quit' or 'manual'. Called by Terminal.boot_sequence() on a
    system without accounts (and again after a factory reset)."""
    while True:
        print("\n=== TERMINALOS SETUP ===")
        print("This computer does not have TerminalOS installed yet.")
        print("[i] Install TerminalOS")
        print("[t] Try TerminalOS without installing (a temporary guest session; nothing is saved)")
        print("[q] Shut down")
        try:
            choice = input("setup> ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return "quit"
        if choice == "q":
            return "quit"
        if choice == "t":
            _live(term)
        elif choice == "i":
            try:
                if _install(term):
                    return "installed"
            except (EOFError, KeyboardInterrupt):
                print()
                return "quit"
        else:
            print("Unknown option.")


def _live(term):
    ok, message = term.enter_live_mode()
    if not ok:
        print(message)
        return
    print("\nLive session. You are 'guest' (password: guest) and the administrator of this temporary system.")
    print("Everything you do here is deleted when you leave. Type 'logout' or 'exit' to leave.\n")
    try:
        term._enter_user("guest")
        term.run_loop()
    finally:
        term.leave_live_mode()
    print("\nThe live session is gone. Nothing was saved.")


def _install(term):
    inst = Installer(term)
    avail = inst.available_software()
    steps = ["name", "account", "root", "look", "software", "review"]
    i = 0
    print("\n=== INSTALL TERMINALOS ===")
    print("Answer each question. Type '<' to go back one question, or 'q!' to cancel.\n")
    while i < len(steps):
        step = steps[i]
        try:
            if step == "name":
                while True:
                    inst.hostname = _ask("Computer name", inst.hostname)
                    error = inst.check_hostname(inst.hostname)
                    if not error:
                        break
                    print(error)
            elif step == "account":
                print("\nCreate your account. It will be the administrator of this system.")
                while True:
                    inst.account = _ask("User name", inst.account or None).strip()
                    pw = _ask("Password", secret=True)
                    pw2 = _ask("Password again", secret=True)
                    error = inst.check_account(inst.account, pw, pw2)
                    if not error:
                        inst.password = pw
                        break
                    print(error)
            elif step == "root":
                print("\nThe root account.")
                print("  [1] Keep the built-in root password")
                print("  [2] Choose my own root password")
                while True:
                    pick = _ask("Choose", "1")
                    if pick in ("1", "2"):
                        break
                inst.root_custom = pick == "2"
                while inst.root_custom:
                    pw = _ask("Root password", secret=True)
                    pw2 = _ask("Root password again", secret=True)
                    error = inst.check_root(pw, pw2)
                    if not error:
                        inst.root_password = pw
                        break
                    print(error)
            elif step == "look":
                print("\nAppearance.")
                while True:
                    theme = _ask("Theme (dark or light)", inst.theme).lower()
                    if theme in ("dark", "light"):
                        inst.theme = theme
                        break
                    print("Type dark or light.")
                while True:
                    number = _ask(f"Wallpaper number (0-{WALLPAPER_COUNT - 1})", str(inst.wallpaper))
                    if number.isdigit() and int(number) < WALLPAPER_COUNT:
                        inst.wallpaper = int(number)
                        break
                    print(f"A number from 0 to {WALLPAPER_COUNT - 1}.")
                print("Apps in the Dock: " + ", ".join(core.DESKTOP_APPS))
                while True:
                    raw = _ask("Dock apps, comma separated (empty = only the Launcher)", ",".join(inst.dock) or "-")
                    names = [] if raw.strip() in ("-", "") else [n.strip() for n in raw.split(",") if n.strip()]
                    error = inst.check_dock(names)
                    if not error:
                        inst.dock = names
                        break
                    print(error)
            elif step == "software":
                if avail:
                    print("\nSoftware to install into your home folder:")
                    for key, filename, description in avail:
                        inst.software[key] = _yes(f"  {filename}: {description}\n  Install it?", inst.software.get(key, True))
            elif step == "review":
                print("\nReady to install:")
                for label, value in inst.summary():
                    print(f"  {label:<14} {value}")
                if not _yes("Install now?", True):
                    raise _Back()
                print()

                def progress(index, total, label, state):
                    if state == "start":
                        print(f"{_bar(index, total)} {index + 1}/{total} {label} ...", end=" ", flush=True)
                    else:
                        print("ok" if state == "done" else "FAILED")
                ok, message = inst.run(progress)
                if not ok:
                    print(f"\nThe installation stopped: {message}")
                    if _yes("Try again?", False):
                        continue
                    return False
                print("\nTerminalOS is installed.")
                print(f"Computer '{inst.hostname}', administrator '{inst.account}'. Welcome!")
                try:
                    input("Press Enter to continue to the login screen... ")
                except EOFError:
                    pass
                return True
            i += 1
        except _Back:
            i = max(0, i - 1)
        except _Cancel:
            print("Installation cancelled.")
            return False
    return False
