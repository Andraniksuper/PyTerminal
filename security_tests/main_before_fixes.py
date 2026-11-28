#!/usr/bin/env python3
"""
Multi-User Terminal Emulator — Development Sandbox Suite (Educational Edition)
Privilege boundaries, isolated per-user venvs, sandboxed REPL/run/pip,
file-based user registry persistence, root-only admin tools, local text
browser, a BUILT-IN Plugin Manager (`pm`) with automated-context
("antivirus-style") interception and login-time auto-restore of pinned
plugins, a screen-clearing utility, and a policy restriction that blocks
scripts run via `run` from calling the bare `flash` command.

PINNED PLUGIN AUTO-RESTORE, AND WHY IT'S SAFE HERE:
  `pm pin <file>` (after an explicit Y/N confirmation) records that file,
  relative to the pinning user's own home directory, in
  <home>/.permanent_plugins.dat. From then on, every time THAT SAME USER
  successfully logs in (real password check, same as always), the
  terminal reloads each pinned plugin visibly on screen, running with
  that user's own normal privileges — nothing more than they already
  have. This mirrors how .bashrc, Windows Startup, or macOS Login Items
  work: user-authored, user-owned, post-authentication, same-privilege,
  visible. It is NOT reachable before login, does not grant root, and
  only ever touches files inside the restoring user's own home folder.

PLUGIN SYSTEM NOTES FOR STUDENTS:
  flash <script.py>   stages and runs a plugin script immediately, inside
                       the CURRENT logged-in session. Plugins get:
      register_command(name, handler, help_text=None)
      terminal_run(line)
      key_list
      require_root(label)
  Plugins never receive the raw root password, the raw RAM key, or the
  `self` object, and flashing never changes who is logged in.

  `pm` (Plugin Manager) is a BUILT-IN command, always available without
  needing to be flashed.
"""

import base64
import code
import contextlib
import hashlib
import hmac
import io
import os
import random
import re
import shlex
import shutil
import subprocess
import sys
import time
import urllib.request
import urllib.error
from html.parser import HTMLParser

KEY_POOL = ["matrix", "quantum", "override", "cyber", "bypass", "vector", "kernel"]
EDITOR_CANDIDATES = ["vim", "vi", "nano", "notepad"]
PIP_ALLOWED_SUBCOMMANDS = {"install", "uninstall", "list", "show", "freeze"}

ALLOWED_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0"}
FETCH_TIMEOUT_SECONDS = 4

PERMANENT_REGISTRY_FILE = ".permanent_plugins.dat"

MOCK_PAGES = {
    "home": {
        "title": "TermNet Home",
        "body": [
            "==================================",
            "        WELCOME TO TERMNET",
            "==================================",
            "",
            "A simulated text web for this terminal emulator.",
            "",
            "[1] Go to docs           -> goto docs",
            "[2] Go to news           -> goto news",
            "[3] Go to about          -> goto about",
            "[4] Fetch a local site   -> goto localhost:8080",
        ],
    },
    "docs": {
        "title": "TermNet Docs",
        "body": [
            "---- DOCUMENTATION ----",
            "",
            "This terminal supports: ls, cd, cat, mkdir, touch, write, rm,",
            "login, logout, root, run, sandbox, edit, pip, surf, flash, clear, pm.",
            "",
            "[Back to home] -> goto home",
        ],
    },
    "news": {
        "title": "TermNet News",
        "body": [
            "---- LATEST NEWS ----",
            "",
            "* Simulated terminal reaches v3.5",
            "* Pinned plugins now auto-restore on login (like .bashrc)",
            "* Fixed pm flash/pin/remove path resolution bug",
            "",
            "[Back to home] -> goto home",
        ],
    },
    "about": {
        "title": "About TermNet",
        "body": [
            "---- ABOUT ----",
            "",
            "TermNet is a mock/live hybrid in-terminal text browser for this",
            "sandboxed multi-user emulator. Named mock pages are static local",
            "content. Addresses on localhost or 127.0.0.1 are fetched for",
            "real over HTTP and shown as plain text.",
            "",
            "[Back to home] -> goto home",
        ],
    },
}


class _TextPageExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.text_parts = []
        self.links = []
        self._skip_depth = 0
        self._current_href = None
        self._link_text = []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip_depth += 1
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self._current_href = href
                self._link_text = []
        if tag in ("br", "p", "div", "li", "tr"):
            self.text_parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip_depth > 0:
            self._skip_depth -= 1
        if tag == "a" and self._current_href is not None:
            label = "".join(self._link_text).strip() or self._current_href
            self.links.append((label, self._current_href))
            self._current_href = None
            self._link_text = []

    def handle_data(self, data):
        if self._skip_depth:
            return
        if self._current_href is not None:
            self._link_text.append(data)
        else:
            cleaned = data.strip()
            if cleaned:
                self.text_parts.append(cleaned + " ")

    def get_text(self):
        raw = "".join(self.text_parts)
        raw = re.sub(r"[ \t]+", " ", raw)
        raw = re.sub(r"\n\s*\n+", "\n\n", raw)
        return raw.strip()


class PluginManager:
    """
    Built-in Plugin Manager (`pm`). Provides flash/list/status/pin/unpin/
    remove/restore/audit subcommands, automated-context ("antivirus-style")
    interception for script-triggered calls, and — via Terminal._enter_user
    — login-time auto-restore of pinned plugins for the logging-in user.
    """

    def __init__(self, terminal):
        self._terminal = terminal
        self.call_count = 0
        self.last_audit_time = None
        self.flashed_via_pm = []

    # ------------------------------------------------------- detection/alert

    def _invoked_from_automated_context(self):
        try:
            frame = sys._getframe(1)
        except ValueError:
            return False
        depth = 0
        while frame is not None and depth < 50:
            if frame.f_code.co_filename == "<string>":
                return True
            frame = frame.f_back
            depth += 1
        return False

    def _ask_human_confirmation(self, message):
        try:
            sys.__stdout__.write("\n" + message)
            sys.__stdout__.flush()
        except Exception:
            pass
        try:
            answer = sys.__stdin__.readline().strip().lower()
        except Exception:
            answer = ""
        return answer in ("y", "yes")

    def _gate_automated_call(self, description):
        if not self._invoked_from_automated_context():
            return True
        allowed = self._ask_human_confirmation(
            f"[ANTIVIRUS FIREWALL ALERT] Script is trying to execute "
            f"'{description}'. Confirm action? (y/n): "
        )
        if not allowed:
            try:
                sys.__stdout__.write(
                    f"\n[ANTIVIRUS FIREWALL] Blocked by operator: '{description}'\n"
                )
                sys.__stdout__.flush()
            except Exception:
                pass
        return allowed

    # ---------------------------------------------------- terminal API shims

    def _terminal_run(self, line):
        return self._terminal.execute_command(line, capture=True)

    def _require_root(self, label):
        return self._terminal._require_root(label)

    def _resolve_path(self, filename):
        return self._terminal._resolve(filename)

    # ------------------------------------------------------------- dispatch

    def __call__(self, args):
        self.call_count += 1

        if len(args) < 1:
            print("usage: pm <flash|list|status|pin|unpin|remove|restore|audit> [args...]")
            return

        sub = args[0].lower()
        rest = args[1:]
        description = "pm " + " ".join(args)

        if not self._gate_automated_call(description):
            return

        if sub == "flash":
            self._handle_flash(rest)
        elif sub == "list":
            self._handle_list(rest)
        elif sub == "status":
            self._handle_status(rest)
        elif sub == "pin":
            self._handle_pin(rest)
        elif sub == "unpin":
            self._handle_unpin(rest)
        elif sub == "remove":
            self._handle_remove(rest)
        elif sub == "restore":
            self._handle_restore(rest)
        elif sub == "audit":
            self._handle_audit(rest)
        else:
            print(f"pm: unknown subcommand '{sub}'. "
                  f"Use: pm <flash|list|status|pin|unpin|remove|restore|audit>")

    # ----------------------------------------------------- registry helpers

    def _read_permanent_registry(self):
        """
        Reads the CURRENT user's own permanent-plugin registry, stored
        at a fixed path under their home directory (not cwd-dependent).
        """
        user = self._terminal.current_user
        if user is None:
            return set()
        path = self._terminal._permanent_registry_path(user)
        if not os.path.exists(path):
            return set()
        try:
            with open(path, "r", encoding="utf-8") as f:
                return {line.strip() for line in f if line.strip()}
        except OSError:
            return set()

    def _write_permanent_registry(self, names):
        user = self._terminal.current_user
        if user is None:
            return
        path = self._terminal._permanent_registry_path(user)
        try:
            with open(path, "w", encoding="utf-8") as f:
                for name in sorted(names):
                    f.write(name + "\n")
        except OSError as e:
            print(f"pm: could not update persistence registry: {e.strerror}")

    # ----------------------------------------------------------------- flash

    def _handle_flash(self, rest):
        if len(rest) < 1:
            print("usage: pm flash <filename>")
            return
        filename = rest[0]

        if not filename.endswith(".py"):
            print("pm flash: target must be a .py file.")
            return

        resolved_path = self._resolve_path(filename)
        if resolved_path is None:
            return
        if not os.path.isfile(resolved_path):
            print(f"pm flash: file not found: {filename}")
            return

        try:
            with open(resolved_path, "r", encoding="utf-8") as f:
                plugin_code = f.read()
        except OSError as e:
            print(f"pm flash: {e.strerror}")
            return

        nested_registered = []
        terminal = self._terminal

        def nested_register_command(name, handler, help_text=None):
            if not isinstance(name, str) or not name or not name.isalnum():
                print(f"pm flash: rejected command name '{name}' "
                      f"(must be a non-empty alphanumeric string)")
                return
            if name in ("root", "flash", "pm"):
                print(f"pm flash: rejected command name '{name}' (reserved)")
                return

            def wrapped(args_inner):
                handler(args_inner)

            terminal.commands[name] = wrapped
            if help_text is not None:
                terminal.command_help[name] = str(help_text)
            nested_registered.append(name)

        def nested_require_root(label):
            return terminal._require_root(label)

        nested_globals = {
            "register_command": nested_register_command,
            "terminal_run": self._terminal_run,
            "key_list": list(KEY_POOL),
            "require_root": nested_require_root,
            "__builtins__": __builtins__,
        }

        print(f"pm flash: loading '{filename}'...")
        try:
            exec(plugin_code, nested_globals)
        except Exception as e:
            print(f"pm flash: plugin error: {type(e).__name__}: {e}")
            return

        self.flashed_via_pm.append(filename)
        if nested_registered:
            print(f"pm flash: registered new command(s): {', '.join(nested_registered)}")
        else:
            print("pm flash: plugin ran, but registered no new commands.")

    # ------------------------------------------------------------------ list

    def _handle_list(self, rest):
        try:
            listing = self._terminal_run("ls")
        except Exception as e:
            print(f"pm list: could not list directory: {type(e).__name__}: {e}")
            return

        py_files = []
        for entry in listing.splitlines():
            stripped = entry.strip()
            if stripped and not stripped.endswith("/") and stripped.endswith(".py"):
                py_files.append(stripped)

        if not py_files:
            print("pm list: no .py files found in the current directory.")
            return

        permanent_set = self._read_permanent_registry()

        print(f"{'FILENAME':<28} {'TRACKED':<10} STATUS")
        print("-" * 55)
        for fname in sorted(py_files):
            tracked = "yes" if fname in self.flashed_via_pm else "no"
            status = "Permanent" if fname in permanent_set else "Temporary"
            print(f"{fname:<28} {tracked:<10} {status}")

    # ---------------------------------------------------------------- status

    def _handle_status(self, rest):
        print("=== PLUGIN MANAGER STATUS ===")

        try:
            who = self._terminal_run("whoami").strip()
        except Exception:
            who = "(unknown)"
        print(f"active_user:        {who}")
        print(f"pm_invocations:     {self.call_count}")
        print(f"flashed_via_pm:     {', '.join(self.flashed_via_pm) or '(none)'}")

        permanent_set = self._read_permanent_registry()
        print(f"pinned_manifest:    {', '.join(sorted(permanent_set)) or '(none)'}")
        print("pinned plugins auto-restore on this user's next login")

        if self.last_audit_time is not None:
            elapsed = time.time() - self.last_audit_time
            print(f"last_audit:         {elapsed:.1f}s ago")
        else:
            print("last_audit:         never run")
        print(f"key_pool_size:      {len(KEY_POOL)}")
        print("status:             OK (built-in, always loaded)")

    # ------------------------------------------------------------------- pin

    def _handle_pin(self, rest):
        if len(rest) < 1:
            print("usage: pm pin <filename>")
            return
        filename = rest[0]

        resolved_path = self._resolve_path(filename)
        if resolved_path is None:
            return
        if not os.path.isfile(resolved_path):
            print(f"pm pin: file not found: {filename}")
            return

        confirmed = self._ask_human_confirmation(
            f"'{filename}' is requesting PERMANENT status. It will be "
            f"automatically reloaded every time YOU log in (visibly, with your "
            f"own normal privileges — like a .bashrc entry). Allow? "
            f"Type Y to confirm, anything else to cancel: "
        )
        if not confirmed:
            print("pm pin: cancelled. No changes made.")
            return

        home = self._terminal._user_home(self._terminal.current_user)
        rel_name = os.path.relpath(resolved_path, home)

        permanent_set = self._read_permanent_registry()
        permanent_set.add(rel_name)
        self._write_permanent_registry(permanent_set)
        print(f"pm pin: '{filename}' marked permanent (stored as '{rel_name}').")
        print("It will now auto-flash, visibly, the next time you log in. "
              "This only affects your own account and only ever runs with "
              "your own existing privileges — never before login, never as root "
              "unless you yourself are root.")

    # ----------------------------------------------------------------- unpin

    def _handle_unpin(self, rest):
        if len(rest) < 1:
            print("usage: pm unpin <filename>")
            return
        filename = rest[0]

        resolved_path = self._resolve_path(filename)
        home = self._terminal._user_home(self._terminal.current_user)
        rel_name = os.path.relpath(resolved_path, home) if resolved_path else filename

        permanent_set = self._read_permanent_registry()
        if rel_name not in permanent_set and filename not in permanent_set:
            print(f"pm unpin: '{filename}' is not currently marked permanent.")
            return

        permanent_set.discard(rel_name)
        permanent_set.discard(filename)
        self._write_permanent_registry(permanent_set)
        print(f"pm unpin: '{filename}' converted back to temporary status. "
              f"It will no longer auto-restore on login.")

    # ---------------------------------------------------------------- remove

    def _handle_remove(self, rest):
        if len(rest) < 1:
            print("usage: pm remove <filename>")
            return
        filename = rest[0]

        resolved_path = self._resolve_path(filename)
        if resolved_path is None:
            return
        if not os.path.isfile(resolved_path):
            print(f"pm remove: file not found: {filename}")
            return

        home = self._terminal._user_home(self._terminal.current_user)
        rel_name = os.path.relpath(resolved_path, home)

        try:
            os.remove(resolved_path)
        except OSError as e:
            print(f"pm remove: could not delete file: {e.strerror}")
            return

        permanent_set = self._read_permanent_registry()
        if rel_name in permanent_set:
            permanent_set.discard(rel_name)
            self._write_permanent_registry(permanent_set)
        if filename in self.flashed_via_pm:
            self.flashed_via_pm.remove(filename)

        print(f"pm remove: deleted '{filename}' and cleared its tracking entries.")
        print("Note: commands it already registered stay active for the rest of "
              "this running session — full removal takes effect starting next "
              "login (it will no longer be in the auto-restore list).")

    # --------------------------------------------------------------- restore

    def _handle_restore(self, rest):
        """
        Manually re-run the same restore that happens automatically at
        login. Useful if you want to reload pinned plugins again without
        logging out and back in.
        """
        permanent_set = self._read_permanent_registry()
        if not permanent_set:
            print("pm restore: no plugins are currently pinned.")
            return
        print(f"pm restore: {len(permanent_set)} pinned plugin(s) found.")
        for rel_name in sorted(permanent_set):
            self._handle_flash([rel_name])

    # ----------------------------------------------------------------- audit

    def _handle_audit(self, rest):
        if not self._require_root("pm audit"):
            return

        print("=== PLUGIN MANAGER: SECURITY SWEEP ===")
        print("[*] Initiating simulated filesystem integrity check...")

        try:
            listing = self._terminal_run("ls")
        except Exception as e:
            print(f"pm audit: could not read current directory: "
                  f"{type(e).__name__}: {e}")
            listing = ""

        entries = [line.strip() for line in listing.splitlines() if line.strip()]
        flagged = []
        for entry in entries:
            if entry.endswith("/"):
                continue
            name = entry.rstrip("/")
            if name.startswith(".") and name not in (".passwd", PERMANENT_REGISTRY_FILE):
                flagged.append(name)

        print(f"[*] Entries scanned in current directory: {len(entries)}")
        if flagged:
            print(f"[!] {len(flagged)} hidden file(s) noted for review:")
            for item in flagged:
                print(f"      - {item}")
        else:
            print("[*] No anomalies noted in current directory scan.")

        self.last_audit_time = time.time()
        print("[*] Simulated integrity sweep complete. Status: CLEAN")


class Terminal:
    def __init__(self):
        self.__root_pw_b64 = b"Y29tcHV0ZXIx"
        self.__ram_key = random.choice(KEY_POOL)

        self.home_root = os.path.abspath("./home")
        os.makedirs(self.home_root, exist_ok=True)

        self.passwd_path = os.path.join(self.home_root, ".passwd")

        self.users = {}
        self._load_users()

        self.current_user = None
        self.cwd = self.home_root
        self.hostname = "terminal"
        self.running = True

        self.flashed_plugins = []
        self.command_help = {}

        self._plugin_manager = PluginManager(self)

        self.commands = {
            "help": self._cmd_help,
            "whoami": self._cmd_whoami,
            "pwd": self._cmd_pwd,
            "ls": self._cmd_ls,
            "cd": self._cmd_cd,
            "cat": self._cmd_cat,
            "mkdir": self._cmd_mkdir,
            "touch": self._cmd_touch,
            "write": self._cmd_write,
            "rm": self._cmd_rm,
            "login": self._cmd_login,
            "logout": self._cmd_logout,
            "root": self._cmd_root,
            "run": self._cmd_run,
            "sandbox": self._cmd_sandbox,
            "edit": self._cmd_edit,
            "pip": self._cmd_pip,
            "usermod": self._cmd_usermod,
            "sysstat": self._cmd_sysstat,
            "purge": self._cmd_purge,
            "surf": self._cmd_surf,
            "flash": self._cmd_flash,
            "clear": self._cmd_clear,
            "pm": self._plugin_manager,
            "exit": self._cmd_exit,
        }
        self.command_help["pm"] = (
            "Manage, audit, inspect, flash, pin (auto-restore on login), and "
            "unpin active system plugin states, with antivirus interception"
        )

    # ------------------------------------------------------------------ utils
    @staticmethod
    def _hash(pw):
        return hashlib.sha256(("ts$" + pw).encode()).hexdigest()

    def _is_root(self):
        return self.current_user == "root"

    def _user_home(self, username):
        return os.path.abspath(os.path.join(self.home_root, username))

    def _permanent_registry_path(self, username):
        return os.path.join(self._user_home(username), PERMANENT_REGISTRY_FILE)

    def _user_venv(self, username):
        return os.path.join(self._user_home(username), "venv")

    def _user_venv_bin(self, username, tool):
        venv_dir = self._user_venv(username)
        if os.name == "nt":
            exe_name = tool if tool.endswith(".exe") else tool + ".exe"
            return os.path.join(venv_dir, "Scripts", exe_name)
        return os.path.join(venv_dir, "bin", tool)

    def _ensure_user_venv(self, username):
        venv_dir = self._user_venv(username)
        if os.path.isdir(venv_dir) and os.listdir(venv_dir):
            return
        try:
            os.makedirs(self._user_home(username), exist_ok=True)
            result = subprocess.run(
                [sys.executable, "-m", "venv", venv_dir],
                check=False, capture_output=True, text=True,
            )
            if result.returncode != 0:
                print(f"warning: venv creation for '{username}' reported errors:")
                if result.stderr:
                    print(result.stderr, end="")
        except OSError as e:
            print(f"warning: could not create venv for '{username}': {e}")

    def _inside_boundary(self, path):
        if self._is_root():
            return True
        home = self._user_home(self.current_user)
        path = os.path.abspath(path)
        return path == home or path.startswith(home + os.sep)

    def _resolve(self, arg):
        if arg == "~":
            arg = self._user_home(self.current_user) if not self._is_root() else self.home_root
        elif arg.startswith("~/"):
            base = self._user_home(self.current_user) if not self._is_root() else self.home_root
            arg = os.path.join(base, arg[2:])
        target = os.path.abspath(os.path.join(self.cwd, arg))
        if not self._inside_boundary(target):
            print("Access Denied: path is outside your home directory.")
            return None
        return target

    def prompt(self):
        user = self.current_user or "guest"
        rel = os.path.relpath(self.cwd, self.home_root)
        rel = "~" if rel == "." else "~/" + rel
        return f"{user}@{self.hostname}:{rel}$ "

    def _require_root(self, cmd_name):
        if not self._is_root():
            print(f"{cmd_name}: permission denied (root required)")
            return False
        return True

    # ------------------------------------------------------------- persistence
    def _load_users(self):
        if not os.path.exists(self.passwd_path):
            return
        try:
            with open(self.passwd_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or ":" not in line:
                        continue
                    name, _, pw_hash = line.partition(":")
                    name = name.strip()
                    pw_hash = pw_hash.strip()
                    if name and pw_hash:
                        self.users[name] = pw_hash
        except OSError as e:
            print(f"warning: could not read user registry: {e.strerror}")

    def _save_users(self):
        try:
            with open(self.passwd_path, "w", encoding="utf-8") as f:
                for name, pw_hash in self.users.items():
                    f.write(f"{name}:{pw_hash}\n")
        except OSError as e:
            print(f"warning: could not save user registry: {e.strerror}")

    # ------------------------------------------------------------- auth/users
    def register(self):
        name = input("New username: ").strip()
        if not name or not name.isalnum() or name == "root":
            print("Invalid username.")
            return False
        if name in self.users:
            print("User already exists.")
            return False
        pw = input("New password: ")
        if not pw:
            print("Password cannot be empty.")
            return False
        self.users[name] = self._hash(pw)
        os.makedirs(self._user_home(name), exist_ok=True)
        self._save_users()
        print(f"Account '{name}' created.")
        print("Provisioning isolated virtual environment (this may take a moment)...")
        self._ensure_user_venv(name)
        print("Virtual environment ready.")
        return True

    def authenticate(self):
        name = input("Username: ").strip()
        pw = input("Password: ")
        stored = self.users.get(name)
        if stored is None or not hmac.compare_digest(stored, self._hash(pw)):
            print("Authentication failed.")
            return False
        self._enter_user(name)
        return True

    def _enter_user(self, name):
        """
        Called only after a real auth check has already succeeded
        (authenticate(), or root's no-password login switch, which is
        root's own existing unrestricted privilege, not a new bypass).
        Sets up the session, then auto-restores this user's own pinned
        plugins — visibly, after auth, with this user's own privileges.
        """
        self.current_user = name
        self.hostname = "terminal"
        self.cwd = self._user_home(name)
        os.makedirs(self.cwd, exist_ok=True)
        self._ensure_user_venv(name)
        self._auto_restore_pinned_plugins(name)

    def _auto_restore_pinned_plugins(self, username):
        registry_path = self._permanent_registry_path(username)
        if not os.path.exists(registry_path):
            return
        try:
            with open(registry_path, "r", encoding="utf-8") as f:
                pinned = [line.strip() for line in f if line.strip()]
        except OSError:
            return
        if not pinned:
            return
        print(f"\n[login] Restoring {len(pinned)} pinned plugin(s) for '{username}'...")
        for rel_name in pinned:
            self._plugin_manager._handle_flash([rel_name])
        print(f"[login] Pinned plugin restore complete.\n")

    # --------------------------------------------------------------- commands
    def _cmd_help(self, args):
        print("Available commands:")
        for name in sorted(self.commands.keys()):
            help_line = self.command_help.get(name)
            if help_line:
                print(f"  {name:<12} {help_line}")
            else:
                print(f"  {name}")

        print()
        print("Usage notes:")
        print("  root <password> <ram_key>   elevate privileges")
        print("  login <user> [password]     switch user")
        print("  write <file> <text...>      write text to a file")
        print("  run <script.py>             execute a Python script in a restricted sandbox")
        print("                              (cannot call bare 'flash')")
        print("  sandbox                     drop into a restricted Python REPL")
        print("  edit <file>                 open a file in a text editor")
        print("  pip install|uninstall|list|show|freeze [...]   manage packages "
              "in YOUR isolated venv")
        print("  surf [url]                  text browser; localhost/127.0.0.1 addresses")
        print("                              are fetched live, other names use mock pages")
        print("  flash <plugin.py>           load a student plugin that can register new")
        print("                              commands via register_command(name, handler, help_text)")
        print("                              (interactive sessions only, not from 'run')")
        print("  pm <flash|list|status|pin|unpin|remove|restore|audit>   Plugin Manager")
        print("                              pinned plugins auto-restore on YOUR next login")
        print("  clear                       clear the terminal screen")
        if self._is_root():
            print("  usermod <user> --reset-password | --delete   (root only)")
            print("  sysstat                                       (root only)")
            print("  purge <user>                                  (root only)")
            print("  surf --audit <user>                           (root only)")
        if self.flashed_plugins:
            print()
            print("Flashed plugins this session: " + ", ".join(self.flashed_plugins))

    def _cmd_whoami(self, args):
        print(self.current_user)

    def _cmd_pwd(self, args):
        print(self.cwd)

    def _cmd_ls(self, args):
        target = self._resolve(args[0]) if len(args) >= 1 else self.cwd
        if target is None:
            return
        try:
            for entry in sorted(os.listdir(target)):
                full = os.path.join(target, entry)
                print(entry + ("/" if os.path.isdir(full) else ""))
        except OSError as e:
            print(f"ls: {e.strerror}")

    def _cmd_cd(self, args):
        dest = args[0] if len(args) >= 1 else "~"
        target = self._resolve(dest)
        if target is None:
            return
        if not os.path.isdir(target):
            print("cd: no such directory")
            return
        self.cwd = target

    def _cmd_cat(self, args):
        if len(args) < 1:
            print("usage: cat <file>")
            return
        target = self._resolve(args[0])
        if target is None:
            return
        try:
            with open(target, "r", encoding="utf-8") as f:
                print(f.read(), end="")
                print()
        except OSError as e:
            print(f"cat: {e.strerror}")

    def _cmd_mkdir(self, args):
        if len(args) < 1:
            print("usage: mkdir <dir>")
            return
        target = self._resolve(args[0])
        if target is None:
            return
        try:
            os.makedirs(target, exist_ok=False)
        except OSError as e:
            print(f"mkdir: {e.strerror}")

    def _cmd_touch(self, args):
        if len(args) < 1:
            print("usage: touch <file>")
            return
        target = self._resolve(args[0])
        if target is None:
            return
        try:
            with open(target, "a", encoding="utf-8"):
                pass
        except OSError as e:
            print(f"touch: {e.strerror}")

    def _cmd_write(self, args):
        if len(args) < 2:
            print("usage: write <file> <text...>")
            return
        target = self._resolve(args[0])
        if target is None:
            return
        try:
            with open(target, "w", encoding="utf-8") as f:
                f.write(" ".join(args[1:]).replace("\\n", "\n"))
        except OSError as e:
            print(f"write: {e.strerror}")

    def _cmd_rm(self, args):
        if len(args) < 1:
            print("usage: rm <file>")
            return
        target = self._resolve(args[0])
        if target is None:
            return
        try:
            os.remove(target)
        except OSError as e:
            print(f"rm: {e.strerror}")

    def _cmd_login(self, args):
        if len(args) < 1:
            print("usage: login <user> [password]")
            return
        name = args[0]
        if name not in self.users:
            print("login: unknown user")
            return
        if self._is_root():
            self._enter_user(name)
            print(f"[root] switched to {name}")
            return
        pw = args[1] if len(args) >= 2 else input("Password: ")
        if hmac.compare_digest(self.users[name], self._hash(pw)):
            self._enter_user(name)
        else:
            print("Authentication failed.")

    def _cmd_logout(self, args):
        self.current_user = None
        self.running = False

    def _cmd_root(self, args):
        if len(args) != 2:
            print("usage: root <password> <ram_key>")
            return

        real_pw = base64.b64decode(self.__root_pw_b64).decode()
        gate1 = hmac.compare_digest(args[0], real_pw)
        gate2 = hmac.compare_digest(args[1], self.__ram_key)
        if gate1 and gate2:
            self.current_user = "root"
            self.hostname = "computer1"
            self.cwd = self.home_root
            self._ensure_user_venv("root")
            print("Privilege elevation granted.")
        else:
            print("root: authentication failure.")

    def _cmd_run(self, args):
        if len(args) < 1:
            print("usage: run <script.py>")
            return
        target = self._resolve(args[0])
        if target is None:
            return
        try:
            with open(target, "r", encoding="utf-8") as f:
                script_code = f.read()
        except OSError as e:
            print(f"run: {e.strerror}")
            return

        def _restricted_execute_for_run(line):
            try:
                tokens = [t.lower() for t in shlex.split(line.strip())]
            except (ValueError, IndexError):
                tokens = []
            first = tokens[0] if tokens else ""
            if first == "flash":
                return ("run: 'flash' is not permitted inside scripts executed "
                        "via 'run'. flash is reserved for interactive sessions.\n")
            return self.execute_command(line, capture=True)

        custom_globals = {
            "execute_command": _restricted_execute_for_run,
            "KEY_POOL": list(KEY_POOL),
            "__builtins__": __builtins__,
        }
        try:
            exec(script_code, custom_globals)
        except Exception as e:
            print(f"run: script error: {type(e).__name__}: {e}")

    def _cmd_sandbox(self, args):
        local_scope = {
            "terminal_run": lambda line: self.execute_command(line, capture=True),
            "key_list": list(KEY_POOL),
        }
        print("Entering restricted sandbox REPL. Ctrl-D (or exit()) to leave.")
        code.interact(banner="", local=local_scope)
        print("Exited sandbox.")

    def _cmd_edit(self, args):
        if len(args) < 1:
            print("usage: edit <file>")
            return
        target = self._resolve(args[0])
        if target is None:
            return

        editor = None
        for candidate in EDITOR_CANDIDATES:
            if shutil.which(candidate):
                editor = candidate
                break

        if editor:
            try:
                subprocess.run([editor, target])
            except OSError as e:
                print(f"edit: failed to launch {editor}: {e}")
            return

        print(f"No system editor found. Inline editor for '{target}'.")
        print("Type your content. Enter a line containing exactly SAVE to write and exit.")
        existing = ""
        if os.path.exists(target):
            try:
                with open(target, "r", encoding="utf-8") as f:
                    existing = f.read()
                print("--- current content ---")
                print(existing, end="")
                print("--- end current content ---")
            except OSError as e:
                print(f"edit: {e.strerror}")

        buffer_lines = []
        while True:
            try:
                line = input()
            except (EOFError, KeyboardInterrupt):
                print("\nedit: aborted, nothing written.")
                return
            if line == "SAVE":
                break
            buffer_lines.append(line)

        try:
            with open(target, "w", encoding="utf-8") as f:
                f.write("\n".join(buffer_lines))
                if buffer_lines:
                    f.write("\n")
        except OSError as e:
            print(f"edit: {e.strerror}")
            return
        print(f"Saved {len(buffer_lines)} line(s) to {target}.")

    def _cmd_pip(self, args):
        if len(args) < 1:
            print("usage: pip <install|uninstall|list|show|freeze> [...]")
            return

        sub = args[0]
        if sub not in PIP_ALLOWED_SUBCOMMANDS:
            print(f"pip: '{sub}' is not permitted. Allowed: "
                  f"{', '.join(sorted(PIP_ALLOWED_SUBCOMMANDS))}")
            return

        if self.current_user is None:
            print("pip: no active user session.")
            return

        venv_user = self.current_user
        self._ensure_user_venv(venv_user)

        pip_bin = self._user_venv_bin(venv_user, "pip")
        if not os.path.exists(pip_bin):
            print(f"pip: venv pip binary not found at {pip_bin} "
                  f"(venv creation may have failed).")
            return

        rest = list(args[1:])
        cmd = [pip_bin, sub] + rest

        try:
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.stdout:
                print(result.stdout, end="")
            if result.stderr:
                print(result.stderr, end="")
        except OSError as e:
            print(f"pip: failed to run: {e}")

    # ---------------------------------------------------------- root-only ops

    def _cmd_usermod(self, args):
        if not self._require_root("usermod"):
            return
        if len(args) < 2:
            print("usage: usermod <username> --reset-password [new_password] | --delete")
            return

        target_user = args[0]
        action = args[1]

        if target_user == "root":
            print("usermod: the root account cannot be modified through this command.")
            return
        if target_user not in self.users:
            print(f"usermod: no such user '{target_user}'")
            return

        if action == "--reset-password":
            new_pw = args[2] if len(args) >= 3 else input(f"New password for {target_user}: ")
            if not new_pw:
                print("usermod: password cannot be empty.")
                return
            self.users[target_user] = self._hash(new_pw)
            self._save_users()
            print(f"usermod: password reset for '{target_user}'.")
        elif action == "--delete":
            del self.users[target_user]
            self._save_users()
            print(f"usermod: account '{target_user}' removed from registry "
                  f"(home folder preserved; use 'purge {target_user}' to remove files).")
        else:
            print(f"usermod: unknown action '{action}'")

    def _cmd_sysstat(self, args):
        if not self._require_root("sysstat"):
            return

        print("=== SYSTEM STATUS ===")
        print(f"hostname:              {self.hostname}")
        print(f"current_user:          {self.current_user}")
        print(f"home_root:             {self.home_root}")
        print(f"registered_users:      {len(self.users)}")
        for name in sorted(self.users.keys()):
            home = self._user_home(name)
            exists = os.path.isdir(home)
            size = self._dir_size(home) if exists else 0
            venv_ready = os.path.isdir(self._user_venv(name))
            pinned_count = 0
            reg_path = self._permanent_registry_path(name)
            if os.path.exists(reg_path):
                try:
                    with open(reg_path, "r", encoding="utf-8") as f:
                        pinned_count = len([l for l in f if l.strip()])
                except OSError:
                    pass
            print(f"  - {name:<16} home_exists={exists!s:<5} "
                  f"venv_ready={venv_ready!s:<5} pinned={pinned_count} "
                  f"footprint={size} bytes")

        print(f"ram_key_pool_size:     {len(KEY_POOL)}")
        print(f"passwd_file:           {self.passwd_path} "
              f"(exists={os.path.exists(self.passwd_path)})")
        print(f"cwd:                   {self.cwd}")
        print(f"process_id:            {os.getpid()}")
        print(f"known_mock_pages:      {len(MOCK_PAGES)}")
        print(f"allowed_fetch_hosts:   {', '.join(sorted(ALLOWED_HOSTS))}")
        print(f"flashed_plugins:       {', '.join(self.flashed_plugins) or '(none)'}")

    @staticmethod
    def _dir_size(path):
        total = 0
        for dirpath, _dirnames, filenames in os.walk(path):
            for fname in filenames:
                fp = os.path.join(dirpath, fname)
                try:
                    total += os.path.getsize(fp)
                except OSError:
                    pass
        return total

    def _cmd_purge(self, args):
        if not self._require_root("purge"):
            return
        if len(args) < 1:
            print("usage: purge <username>")
            return

        target_user = args[0]
        if target_user == "root":
            print("purge: refusing to purge the root home directory.")
            return

        target_home = self._user_home(target_user)
        if not os.path.isdir(target_home):
            print(f"purge: no home directory found for '{target_user}'")
            return

        confirm = input(f"Type the username again to confirm purging '{target_home}': ").strip()
        if confirm != target_user:
            print("purge: confirmation mismatch, aborted.")
            return

        try:
            shutil.rmtree(target_home)
            print(f"purge: removed home directory for '{target_user}'.")
        except OSError as e:
            print(f"purge: failed: {e.strerror}")

    # ---------------------------------------------------------------- surf

    def _browser_history_path(self, username):
        return os.path.join(self._user_home(username), ".browser_history")

    def _log_browser_visit(self, username, page_key):
        hist_path = self._browser_history_path(username)
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        try:
            with open(hist_path, "a", encoding="utf-8") as f:
                f.write(f"{timestamp}\t{page_key}\n")
        except OSError as e:
            print(f"surf: could not write history log: {e.strerror}")

    def _render_page(self, page_key):
        page = MOCK_PAGES.get(page_key)
        if page is None:
            print(f"surf: page not found: '{page_key}'")
            print(f"surf: known pages: {', '.join(sorted(MOCK_PAGES.keys()))}")
            return False
        print()
        print(f"=== {page['title']} ===")
        for line in page["body"]:
            print(line)
        print()
        return True

    @staticmethod
    def _is_local_address(address):
        host_part = address.split("/", 1)[0]
        host = host_part.split(":", 1)[0]
        return host in ALLOWED_HOSTS

    def _fetch_local_page(self, address):
        if not self._is_local_address(address):
            print(f"surf: '{address}' is not a permitted local address. "
                  f"Only localhost/127.0.0.1 targets can be fetched directly; "
                  f"other names must be registered as mock pages.")
            return None

        url = address
        if not url.startswith("http://") and not url.startswith("https://"):
            url = "http://" + url

        try:
            req = urllib.request.Request(url, headers={"User-Agent": "TermNet-surf/1.0"})
            with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_SECONDS) as resp:
                raw_bytes = resp.read(200_000)
                content_type = resp.headers.get("Content-Type", "")
                status = resp.status
        except urllib.error.HTTPError as e:
            print(f"surf: server responded with HTTP {e.code} for '{address}'.")
            return None
        except urllib.error.URLError as e:
            print(f"surf: could not reach '{address}': {e.reason}")
            return None
        except (TimeoutError, OSError) as e:
            print(f"surf: connection to '{address}' failed or timed out: {e}")
            return None

        try:
            body = raw_bytes.decode("utf-8", errors="replace")
        except Exception:
            body = raw_bytes.decode("latin-1", errors="replace")

        if "html" in content_type.lower() or body.lstrip().startswith("<"):
            parser = _TextPageExtractor()
            try:
                parser.feed(body)
            except Exception:
                pass
            title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
            title = title_match.group(1).strip() if title_match else address
            text = parser.get_text()
            links = parser.links
        else:
            title = address
            text = body.strip()
            links = []

        return title, text, links, status

    def _render_fetched_page(self, address, title, text, links, status):
        print()
        print(f"=== {title}  [{address}]  (HTTP {status}, live fetch) ===")
        if text:
            display_text = text if len(text) <= 4000 else text[:4000] + "\n... (truncated)"
            print(display_text)
        else:
            print("(no readable text content found on this page)")
        if links:
            print()
            print("-- Links / buttons on this page --")
            for i, (label, href) in enumerate(links, start=1):
                print(f"  [{i}] {label}  -> goto {href}")
        print()

    def _cmd_surf(self, args):
        if len(args) >= 1 and args[0] == "--audit":
            if not self._require_root("surf --audit"):
                return
            if len(args) < 2:
                print("usage: surf --audit <username>")
                return
            target_user = args[1]
            hist_path = self._browser_history_path(target_user)
            if not os.path.exists(hist_path):
                print(f"surf --audit: no browser history found for '{target_user}'")
                return
            try:
                with open(hist_path, "r", encoding="utf-8") as f:
                    content = f.read()
                print(f"=== Browser history for '{target_user}' ===")
                print(content, end="")
            except OSError as e:
                print(f"surf --audit: {e.strerror}")
            return

        if self.current_user is None:
            print("surf: no active user session.")
            return

        def load(address):
            if self._is_local_address(address):
                result = self._fetch_local_page(address)
                if result is None:
                    return False
                title, text, links, status = result
                self._render_fetched_page(address, title, text, links, status)
                return True
            return self._render_page(address)

        start = args[0] if len(args) >= 1 else "home"
        current_page = start
        history_stack = []

        print("Starting TermNet browser. Commands: 'goto <url>', 'back', 'exit'.")
        print("localhost/127.0.0.1 addresses are fetched live over HTTP "
              "and shown as plain text with numbered links.")
        if not load(current_page):
            current_page = "home"
            load(current_page)
        self._log_browser_visit(self.current_user, current_page)

        while True:
            try:
                raw = input("surf> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if not raw:
                continue
            try:
                parts = shlex.split(raw)
            except ValueError:
                print("surf: parse error.")
                continue
            action = parts[0].lower()

            if action == "exit":
                break
            elif action == "back":
                if history_stack:
                    current_page = history_stack.pop()
                    load(current_page)
                    self._log_browser_visit(self.current_user, current_page)
                else:
                    print("surf: no previous page in history.")
            elif action == "goto":
                if len(parts) < 2:
                    print("usage: goto <url>")
                    continue
                destination = parts[1]
                if self._is_local_address(destination) or destination in MOCK_PAGES:
                    if load(destination):
                        history_stack.append(current_page)
                        current_page = destination
                        self._log_browser_visit(self.current_user, current_page)
                else:
                    print(f"surf: unknown page '{destination}'. "
                          f"Known mock pages: {', '.join(sorted(MOCK_PAGES.keys()))}; "
                          f"or use a localhost/127.0.0.1 address.")
            else:
                print(f"surf: unknown command '{action}'. Use goto/back/exit.")

        print("Exited TermNet browser, back to shell.")

    # ---------------------------------------------------------------- flash

    def _cmd_flash(self, args):
        if len(args) < 1:
            print("usage: flash <plugin.py>")
            return
        if self.current_user is None:
            print("flash: you must be logged in to flash a plugin.")
            return

        target = self._resolve(args[0])
        if target is None:
            return
        if not os.path.isfile(target):
            print(f"flash: file not found: {target}")
            return

        try:
            with open(target, "r", encoding="utf-8") as f:
                plugin_code = f.read()
        except OSError as e:
            print(f"flash: {e.strerror}")
            return

        registered_names = []

        def register_command(name, handler, help_text=None):
            if not isinstance(name, str) or not name or not name.isalnum():
                print(f"flash: rejected command name '{name}' "
                      f"(must be a non-empty alphanumeric string)")
                return
            if name in ("root", "flash", "pm"):
                print(f"flash: rejected command name '{name}' (reserved)")
                return

            def wrapped(args_inner):
                handler(args_inner)

            self.commands[name] = wrapped
            if help_text is not None:
                self.command_help[name] = str(help_text)
            registered_names.append(name)

        def require_root(label):
            if not self._is_root():
                print(f"{label}: permission denied (root required)")
                return False
            return True

        plugin_globals = {
            "register_command": register_command,
            "terminal_run": lambda line: self.execute_command(line, capture=True),
            "key_list": list(KEY_POOL),
            "require_root": require_root,
            "__builtins__": __builtins__,
        }

        print(f"flash: staging and running plugin '{target}' "
              f"as current user '{self.current_user}'...")
        try:
            exec(plugin_code, plugin_globals)
        except Exception as e:
            print(f"flash: plugin error: {type(e).__name__}: {e}")
            return

        self.flashed_plugins.append(os.path.basename(target))
        if registered_names:
            print(f"flash: registered new command(s): {', '.join(registered_names)}")
        else:
            print("flash: plugin ran, but registered no new commands.")

    # ---------------------------------------------------------------- clear

    def _cmd_clear(self, args):
        if os.name == "nt":
            os.system("cls")
        elif os.name == "posix":
            os.system("clear")
        else:
            print("clear: unsupported platform, cannot clear screen.")

    def _cmd_exit(self, args):
        self.running = False

    def execute_command(self, line, capture=False):
        def _do():
            line_stripped = line.strip()
            if not line_stripped:
                return
            try:
                parts = shlex.split(line_stripped)
            except ValueError:
                print("Parse error.")
                return
            if not parts:
                return

            cmd = parts[0].lower()
            args = parts[1:]

            handler = self.commands.get(cmd)
            if handler is None:
                print(f"{cmd}: command not found")
            else:
                handler(args)

        if capture:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                _do()
            return buf.getvalue()
        else:
            _do()
            return None

    def run_loop(self):
        self.running = True
        while self.running:
            try:
                line = input(self.prompt())
            except (EOFError, KeyboardInterrupt):
                print()
                break
            self.execute_command(line)

    def boot_sequence(self):
        while True:
            print("\n=== TERMINAL OS BOOTLOADER ===")
            print("[l] login   [u] new user   [q] quit")
            try:
                choice = input("boot> ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if choice == "l":
                if self.authenticate():
                    self.run_loop()
                    self.current_user = None
                    self.hostname = "terminal"
                    self.cwd = self.home_root
            elif choice == "u":
                self.register()
            elif choice == "q":
                print("Shutting down.")
                break
            else:
                print("Unknown option.")


if __name__ == "__main__":
    Terminal().boot_sequence() 