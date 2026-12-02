#!/usr/bin/env python3
"""
Multi-User Terminal Emulator — Development Sandbox Suite (Educational Edition)
Privilege boundaries, isolated per-user venvs, REPL/run/pip,
file-based user registry persistence, root-only admin tools, local text
browser, a BUILT-IN Plugin Manager (`pm`) with automated-context
("antivirus-style") prompts and login-time auto-restore of pinned
plugins, a screen-clearing utility, and a policy restriction that blocks
scripts run via `run` from starting the desktop. Scripts MAY use `pm` and plugin commands, but anything
that loads or removes a plugin (`pm flash`, `restore`, `unpin`, `remove`) asks the person at the keyboard first.

START IT:  python main.py [--gui | --text] [--windowed] [--light]
  main.py is the only entry point. The graphical desktop (gui.py) is a layer that main.py loads on top of the
  Terminal created here: `python main.py` opens it when this is a real terminal that can show one, `--text`
  forces the text shell, and the `gui` command opens it on a running text session.

SECURITY NOTES (read before trusting this program):
  * `run`, `pm flash` and `sandbox` execute Python INSIDE this
    process. They are NOT an OS-level sandbox: such code has full access to
    the host machine and to the Terminal object. The restrictions on them
    (file boundary, the `pm` confirmation prompt for scripts)
    are guard rails for honest use, not protection against hostile code.
  * The root password / RAM-key pool are deliberately simple (this is a
    teaching "hack the root" challenge) and are an accepted risk.
  * Everything else (file boundary incl. symlinks, usernames, password
    hashing + login lockout, surf host allow-list, pip options, editor
    restricted mode, terminal-escape stripping) is enforced in code.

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
  pm flash <script.py>  stages and runs a plugin script immediately, inside
                       the CURRENT logged-in session. Plugins get:
      register_command(name, handler, help_text=None)
      terminal_run(line)
      key_list
      require_root(label)
      register_app(...), request_gui(reason, launch)   (GUI mode: the user is asked)
  Plugins never receive the raw root password, the raw RAM key, or the
  `self` object, and flashing never changes who is logged in.

  `pm` (Plugin Manager) is a BUILT-IN command, always available without
  needing to be flashed.
"""

import base64
import builtins
import code
import contextlib
import hashlib
import hmac
import io
import ipaddress
import json
import os
import random
import secrets
import re
import shlex
import shutil
import struct
import subprocess
import threading
import sys
import time
import urllib.request
import urllib.error
from html.parser import HTMLParser
from urllib.parse import urlsplit

KEY_POOL = ["matrix", "quantum", "override", "cyber", "bypass", "vector", "kernel"]
EDITOR_CANDIDATES = ["vim", "vi", "nano", "notepad"]
# Restricted-mode flags: no shell escapes / no opening other files from the editor.
EDITOR_RESTRICTED_FLAGS = {"vim": ["-Z"], "vi": ["-Z"], "nano": ["-R"]}
PIP_ALLOWED_SUBCOMMANDS = {"install", "uninstall", "list", "show", "freeze"}
# Only these options may be passed through to pip (everything else is refused).
PIP_ALLOWED_FLAGS = {
    "install": {"--upgrade", "-U", "--no-cache-dir", "-q", "--quiet"},
    "uninstall": {"-y", "--yes"},
    "list": {"--outdated", "-o", "--uptodate", "-u", "--not-required",
             "--format=columns", "--format=freeze", "--format=json"},
    "show": {"-f", "--files", "-v", "--verbose"},
    "freeze": {"--local", "-l"},
}
PIP_TAKES_PACKAGES = {"install", "uninstall", "show"}
PIP_PACKAGE_SPEC = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*"                       # name
    r"(\[[A-Za-z0-9,._-]+\])?"                           # optional extras
    r"(([<>=!~]=?|===)[A-Za-z0-9.*+!_-]+"                # optional version
    r"(,([<>=!~]=?|===)[A-Za-z0-9.*+!_-]+)*)?$"
)
PIP_ARCHIVE_SUFFIXES = (".whl", ".zip", ".tar.gz", ".tgz", ".tar", ".egg", ".py")

ADMINS_FILE = ".admins"          # in ./home: one admin per line; the FIRST line is the default admin
ROOT_PW_FILE = ".root_pw"        # in ./home: hash of a custom root password (absent = built-in one)
BOOT_SEAL_FILE = ".boot_seal"    # in ./home: Boot Guard fingerprints of the boot code and privilege files
BOOT_LOG_FILE = ".boot_log"      # in ./home: append-only-by-the-app log of Boot Guard events
GATED_PM_SUBCOMMANDS = ("flash", "restore", "unpin", "remove")   # ask the user when called by a script / plugin / app
CONFIG_FILE = "config.cf"        # next to main.py: settings administrators may change (sealed like the code)
HOSTING_FILE = "hosting.cf"      # next to main.py: everything about shared hosting and the messenger (sealed the same way)
CONFIG_FILES = (CONFIG_FILE, HOSTING_FILE)
WALLPAPER_DIR = "wallpapers"     # inside EVERY user's home folder: the user's own desktop pictures
DESKTOP_DIR = "Desktop"          # inside EVERY user's home folder: what the desktop shows as icons
GUEST_DIR = ".guests"               # ./home/.guests/<name>: marks a temporary guest account (host_guest); it is deleted when the visit ends
GUEST_COMMANDS = frozenset({"ls", "cat", "pwd", "whoami", "date", "echo", "help", "hostname", "who", "quota", "uptime", "docs", "clear", "exit", "logout"})
TOTP_DIR = ".totp"                # ./home/.totp/<admin>: the secret of an administrator's authenticator (0600)
NAS_DIR = ".nas"                 # ./home/.nas = the virtual NAS "Shared": one folder every account can read and write (Files > Shared, `~shared` in the terminal)
BOOT_CODE_FILES = ("main.py", "gui.py", "host.py", "webdesk.py", "webtk.py", "chat.py", "installer.py", "backup.py", "sandbox.py", "market.py", "updater.py", CONFIG_FILE, HOSTING_FILE)   # the "bootloader": what runs before any user is logged in

# GUI apps that plugins may add to the desktop Dock (see register_app in the plugin guide)
DESKTOP_APPS = ("Terminal", "Browser", "Files", "TextEdit", "Settings", "Photos", "Messages", "Marketplace", "Help", "Search", "Notifications")    # the built-in desktop apps
BUILTIN_APP_NAMES = {name.lower() for name in DESKTOP_APPS} | {"launcher"}            # a plugin app cannot use these
MAX_PLUGIN_APPS = 12
APP_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _-]{0,19}$")
APP_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")

# config.cf settings: key -> (kind, default, bound1, bound2). Anything not listed here is not configurable
# (the root password, the RAM key pool and how plugins run are deliberately fixed in code).
CONFIG_SPEC = {
    "login_max_failures": ("int", 5, 1, 50),       # wrong passwords before an account is locked
    "login_hide_users": ("bool", False, None, None),   # the desktop login screen asks for a user name instead of showing the accounts
    "login_lock_seconds": ("int", 30, 0, 3600),    # how long it stays locked (0 = no lock)
    "max_plugin_apps": ("int", 12, 1, 16),          # GUI apps a plugin session may add to the Dock
    "language": ("choice", "en", ("en", "ru"), None),   # language of messages and the desktop for people who have not chosen one (the `lang` command, Settings > Appearance)
    "default_theme": ("choice", "dark", ("dark", "light"), None),   # desktop appearance when a user has no saved one
    "fullscreen": ("bool", True, None, None),      # desktop starts full screen (python main.py --windowed overrides)
    "default_wallpaper": ("int", 0, 0, 99),        # built-in wallpaper (number) for users who have not chosen one
    "storage_user_mb": ("int", 0, 0, 1000000),     # most data one account's folder may hold, in MB (0 = no limit; the user's venv is not counted)
    "storage_total_mb": ("int", 0, 0, 10000000),   # most data all of ./home may hold together, in MB (0 = no limit); the shared NAS is not counted here
    "nas_mb": ("int", 1024, 0, 10000000),          # size limit of the virtual NAS "Shared" in MB (0 = no limit)
    "nas_history": ("int", 5, 0, 50),              # earlier versions of a file in Shared that are kept when it is overwritten (0 = none)
    "nas_trash_days": ("int", 14, 0, 3650),        # days a deleted Shared file stays in the Trash (0 = until emptied)
    "nas_trash_mb": ("int", 512, 1, 1000000),      # most the Trash of Shared may hold, in MB (the oldest go first)
    "search_files": ("int", 3000, 100, 100000),    # `find` looks into this many files at most
    "search_results": ("int", 50, 5, 500),         # `find` shows this many hits at most
    "market": ("bool", True, None, None),           # the plugin marketplace (`market`, the Marketplace app) may talk to the plugin library on GitHub
    "market_max_kb": ("int", 500, 50, 2000),
    "update": ("bool", True, None, None),            # the `update` command may look at the project's source on GitHub (and an administrator may install it)        # biggest plugin file the marketplace downloads, in KB
    "plugin_sandbox": ("bool", True, None, None),  # plugins nobody approved run in the plugin sandbox (sandbox.py): read-only, no programs, no network. false = they run inside TerminalOS as before
    "sandbox_workers": ("int", 4, 1, 16),          # sandboxed plugins one session may run at once (each is a small process)
    "sandbox_call_seconds": ("int", 20, 1, 600),   # a sandboxed plugin command that takes longer than this is stopped
    "sandbox_memory_mb": ("int", 512, 64, 4096),   # memory limit of one sandboxed plugin
    "sandbox_data_kb": ("int", 256, 1, 4096),      # one data file of a sandboxed plugin that was allowed own-data may hold this much (kB)
    "sandbox_data_files": ("int", 40, 1, 500),     # ... and it may keep this many data files
    "backup_keep": ("int", 7, 1, 200),             # backups kept in backups/ (the oldest are deleted after a new one is made)
    "wallpaper_max_mb": ("int", 50, 1, 200),       # biggest picture file the desktop will load (wallpapers and Photos)
    # which apps a user's Dock starts with when they have not arranged it themselves (the Launcher is always there)
    "default_dock": ("names", "Terminal,Browser,Files,TextEdit,Settings", DESKTOP_APPS, None),
}

# hosting.cf settings (same format, same sealing): shared hosting (host.py), the browser desktop (webdesk.py) and the
# messenger (chat.py). Every size and rate limit of those layers lives here.
HOSTING_SPEC = {
    "host_name": ("host", "", None, None),          # this host's name in messenger addresses (user@host_name), shown everywhere; empty = the computer name
    "chat_hostname": ("host", "", None, None),      # this host's PUBLIC domain name (or IP) for open messaging between hosts; HIDDEN everywhere in the system, shown only by `config get chat_hostname` and Settings > Config
    "host_port": ("int", 2323, 1024, 65535),        # TCP port of `host start`
    "host_max_sessions": ("int", 8, 1, 64),         # people connected at once
    "host_per_ip": ("int", 3, 1, 16),               # connections at once from one address
    "host_idle_minutes": ("int", 15, 1, 1440),      # an idle connection is closed after this long
    "host_login_seconds": ("int", 60, 10, 600),     # time a visitor has to log in
    "host_pending_max": ("int", 8, 1, 64),          # visitors that are connected but not logged in yet, all addresses together (the rest are refused until some log in or time out)
    "host_pending_idle": ("int", 20, 5, 300),       # a TEXT connection that sends nothing at all is closed after this many seconds
    "host_connect_per_minute": ("int", 30, 5, 600), # new connections one address may make per minute (more are refused, not banned)
    "host_ban_failures": ("int", 5, 2, 100),        # failed logins from one address before it is banned ...
    "host_ban_seconds": ("int", 300, 10, 86400),    # ... for this long
    "host_line_chars": ("int", 4096, 256, 65536),   # longest line a text visitor may send
    "host_cpu_minutes": ("int", 60, 1, 1440),       # CPU time of one visitor's process
    "host_file_mb": ("int", 100, 1, 2048),          # biggest file a visitor's process may write
    "host_open_files": ("int", 256, 32, 4096),      # open files of one visitor's process
    "host_lan": ("bool", False, None, None),        # allow `host start --lan`: listen on the network, not only on this computer
    "host_require_tls": ("bool", True, None, None), # listening on the network (--lan) is refused unless the host runs with TLS (--tls cert key)
    "host_guest": ("bool", False, None, None),      # visitors may look around as a temporary READ-ONLY guest (no password, no account kept); at most host_guest_max at once
    "host_guest_max": ("int", 5, 1, 100),           # ... this many guests at the same time
    "host_guest_per_hour": ("int", 20, 1, 1000),    # ... and one address may start this many guest visits per hour
    "host_register": ("bool", False, None, None),   # remote visitors may create their own accounts
    "host_max_accounts": ("int", 100, 1, 10000),    # ... until this many accounts exist
    "host_register_per_hour": ("int", 3, 1, 100),   # ... at most this many tries per hour from one address
    "host_update_check_hours": ("int", 24, 0, 720), # the running host looks for a newer version on GitHub this often and tells administrators (0 = never; it never installs by itself)
    "host_expire_days": ("int", 0, 0, 3650),        # an account nobody logged in to for this many days is removed (0 = never). Administrators are never removed
    "host_user_plugins": ("choice", "off", ("off", "sandbox"), None),   # may visitors load their OWN plugin files? off = only approved plugins; sandbox = their own run in the plugin sandbox (approved ones still run unsandboxed)
    "host_backup_hours": ("int", 0, 0, 720),        # the running host makes a backup (see `sysbackup`) when the newest one is older than this many hours (0 = never)
    "host_expire_keep": ("bool", True, None, None), # removed accounts: true = their folder is moved to home/.expired/ (an administrator clears it), false = deleted
    "host_web": ("bool", True, None, None),         # `host start` also opens the browser desktop (webdesk.py)
    "host_web_port": ("int", 2380, 1024, 65535),    # port of the browser desktop
    "host_trust_proxy": ("bool", False, None, None),# behind a reverse proxy on THIS computer (nginx/Caddy): take the visitor's address from its X-Real-IP header
    "web_text_kb": ("int", 200, 1, 2048),           # browser TextEdit: biggest text file
    "web_upload_kb": ("int", 350, 1, 2048),         # browser Files: biggest upload
    "web_picture_kb": ("int", 2000, 50, 20000),     # browser Photos / download: biggest file sent to the page
    "web_list_max": ("int", 500, 50, 5000),         # entries shown per folder
    "web_photos_max": ("int", 200, 10, 2000),       # pictures listed by Photos
    "chat_max_chars": ("int", 2000, 50, 20000),     # longest message
    "chat_keep_kb": ("int", 512, 16, 8192),         # stored messages per user; the oldest are dropped beyond this
    "chat_file_kb": ("int", 64, 0, 512),            # biggest file one message may carry, in kB (0 = no files in messages)
    "chat_files_mb": ("int", 100, 1, 10000),        # all files kept for messages together; the oldest are deleted beyond this
    "chat_rate_per_minute": ("int", 20, 1, 600),    # messages one user may send per minute
    "chat_federation": ("bool", False, None, None), # talk to other hosts (paired, open, unsafe): opens the messenger port chat_port
    "chat_port": ("int", 2381, 0, 65535),           # port of the messenger between hosts (/federation/*), separate from the browser desktop. 0 = share the browser port (host_web_port) as before
    "chat_retry_hours": ("int", 24, 1, 720),        # how long a message to an unreachable host is retried
    "chat_peer_rate": ("int", 120, 5, 6000),        # messages per minute accepted from one paired host
    "chat_open": ("bool", True, None, None),        # open messaging: hosts that are not paired may exchange messages (the sender is verified by a call back over HTTPS)
    "chat_open_rate": ("int", 30, 1, 3000),         # messages per minute accepted from one unpaired host
    "chat_open_rate_global": ("int", 300, 5, 30000),# ... and from all unpaired hosts together
    "chat_plain": ("bool", True, None, None),       # messages to / from hosts WITHOUT a domain name or HTTPS (IP address, LAN): only after the sender's user approved the warning
    "chat_plain_lan": ("bool", False, None, None),  # ... may such a host be on a private network (LAN)? Default false: on a public server it stops visitors from reaching machines inside the network. Set true on a private host / LAN
    "chat_outbox_max": ("int", 50, 1, 1000),        # messages one user may have waiting for delivery to other hosts at once
    "chat_plain_wait": ("int", 5, 5, 60),           # seconds the warning is shown before the user can press Approve
}
CONFIG_SPEC.update(HOSTING_SPEC)
CONFIG_DEFAULTS = {k: v[1] for k, v in CONFIG_SPEC.items()}
MAX_USERNAME_LEN = 32

# Text mode (`surf`) may only fetch ONE live address: localhost:8080. The desktop Browser app may open any
# http(s) site (see Terminal._web_url).
ALLOWED_HOSTS = {"localhost", "127.0.0.1"}
TEXT_BROWSER_PORT = 8080
VERSION = "1.05"                     # the version this copy belongs to (updater.py compares it with main on GitHub; bump it with every user-visible change and add a CHANGELOG.md section)
FETCH_TIMEOUT_SECONDS = 4
WEB_TIMEOUT_SECONDS = 12
WEB_MAX_BYTES = 600_000

# SHA-256 of the plugins that ship with TerminalOS (optional/, examples/). In a LOCAL session a plugin with exactly one of
# these hashes runs trusted (inside TerminalOS) even while the plugin sandbox is on. Visitors of a shared host still need
# `host approve`. This list is part of main.py, so Boot Guard seals it; security_tests/suite_test.py fails when a shipped
# plugin was edited and its hash here was not updated.
OFFICIAL_PLUGIN_SHA256 = {
    "suite_offical_plugin.py": "9d49623d15a979df7d47c1efe1b87a1d280261843e90312990a3f81c52180ea4",
    "hello_gui_app.py": "337c64a0b08cb12a3e429e30233306c4b02168523718caa9a3379a2c2043e7ef",
}
PERMANENT_REGISTRY_FILE = ".permanent_plugins.dat"
SYSTEM_FILE = ".system.json"                        # written by the installer: computer name, install time
HOST_PLUGINS_FILE = ".host_plugins.json"            # plugins an administrator approved for REMOTE sessions (name -> path, sha256)
ACTIVITY_DIR = ".activity"                        # one empty file per account; its modification time = the last login (for host_expire_days)
EXPIRED_DIR = ".expired"                          # folders of accounts removed by host_expire_days (host_expire_keep)
LESSONS_DIR = "lessons"                             # lesson files next to the program
LESSON_STATE_FILE = ".lessons.json"                 # per user: which steps are done
NOTIFY_FILE = ".notifications.json"                 # per user: what `notify` stored
TRASH_DIR = ".trash"                                # deleted files of Shared (outside every boundary)
HISTORY_DIR = ".history"                            # earlier versions of Shared files
UPDATE_NOTICE_FILE = ".update_notice.json"           # written by the hosting server's daily update check: {"version", "sha", "at"}
HOST_SESSIONS_FILE = ".host_sessions.json"          # written by the hosting server: who is connected (for `who`)
# What a remote (shared-hosting) session may NOT do: anything that runs Python in-process, reaches the host machine,
# changes the system or switches identity. Administration stays at the local keyboard.
REMOTE_BLOCKED = frozenset({"run", "sandbox", "edit", "pip", "surf", "gui", "sudo", "root", "login", "usermod", "purge",
                            "sysstat", "admin", "rootpw", "boot", "config", "rename", "host", "factory", "sysbackup", "update", "doctor", "totp"})
COMMAND_PREFS_FILE = ".command_prefs.json"       # per user: which plugin commands / apps are switched off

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
            "login, logout, root, run, sandbox, edit, pip, surf, clear, pm (pm flash loads plugins).",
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
            "content. In this text browser only localhost:8080 is fetched for",
            "real over HTTP and shown as plain text. The desktop Browser app",
            "can open any web site.",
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


def _clean_text(value, limit):
    """Text from a plugin that is shown to the user: no control characters, bounded length."""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(value)).strip()[:limit]


# ---- Languages (v1.05): English is the program's own text; Russian comes from this table. ----------------------------
# Exact English text -> Russian. A text that is not listed stays English, so nothing breaks when a new message is added.
# A key that ends in a space, a colon or a dash is also used as a prefix: "Delete " + name -> "Удалить " + name.
# The browser page and the Tk desktop use the same table (webdesk.py puts it into the page, gui.py reads it).
LANGUAGES = {"en": "English", "ru": "Русский"}
I18N_RU = {
    # boot, login, account
    "=== TERMINAL OS BOOTLOADER ===": "=== ЗАГРУЗЧИК TERMINAL OS ===",
    "[l] login   [u] new user   [q] quit": "[l] войти   [u] новый пользователь   [q] выйти",
    "Unknown option.": "Неизвестный пункт.",
    "Shutting down.": "Выключение.",
    "Username: ": "Имя пользователя: ",
    "Password: ": "Пароль: ",
    "New username: ": "Новое имя пользователя: ",
    "New password: ": "Новый пароль: ",
    "User already exists.": "Такой пользователь уже существует.",
    "Password cannot be empty.": "Пароль не может быть пустым.",
    "Preparing your isolated virtual environment in the background (pip waits for it if needed).":
        "Ваше изолированное виртуальное окружение готовится в фоне (pip дождётся его, если нужно).",
    "Available commands:": "Доступные команды:",
    "Usage notes:": "Подсказки:",
    "Remote session: you can work with your own files and the approved plugins.":
        "Удалённый сеанс: вы можете работать со своими файлами и одобренными плагинами.",
    "Flashed plugins this session: ": "Плагины, загруженные в этом сеансе: ",
    "Language: ": "Язык: ",
    "Languages: en (English), ru (Русский)": "Языки: en (English), ru (Русский)",
    "Language set to English.": "Язык: английский.",
    "Language set to Russian.": "Язык: русский.",
    "usage: lang [en|ru|default]": "использование: lang [en|ru|default]",
    "the language: lang | lang en | lang ru | lang default (Settings > Appearance in the desktop)":
        "язык: lang | lang en | lang ru | lang default (в рабочем столе: Настройки > Оформление)",
    # help lines
    "elevate privileges": "повысить права",
    "switch user": "сменить пользователя",
    "write text to a file": "записать текст в файл",
    "open a file in a text editor": "открыть файл в текстовом редакторе",
    "who is logged in (here and over the network)": "кто вошёл (здесь и по сети)",
    "clear the terminal screen": "очистить экран терминала",
    "list files": "список файлов",
    "print the working directory": "показать текущую папку",
    "change directory": "перейти в папку",
    "make a directory": "создать папку",
    "remove a file or an empty directory": "удалить файл или пустую папку",
    "show a file": "показать файл",
    "show the current user": "показать текущего пользователя",
    "end the session": "завершить сеанс",
    "log out": "выйти из учётной записи",
    "search the names and text of your files and of Shared": "поиск по именам и тексту ваших файлов и Общей папки",
    "your notifications: notify | notify add <text> | notify clear": "ваши уведомления: notify | notify add <текст> | notify clear",
    "learn by doing: lesson | lesson start <name> | lesson check": "учитесь на практике: lesson | lesson start <имя> | lesson check",
    "write a plugin: plugin new <name> | check <file> | pack <file>": "напишите плагин: plugin new <имя> | check <файл> | pack <файл>",
    "the Trash of Shared: trash | trash restore <id> | trash empty (administrators)":
        "Корзина общей папки: trash | trash restore <id> | trash empty (администраторы)",
    "earlier versions of a file in Shared: versions <file> [restore <version>]":
        "прежние версии файла в Общей папке: versions <файл> [restore <версия>]",
    # web page: general
    "About": "О системе", "Account": "Учётная запись", "All": "Все", "Appearance": "Оформление",
    "Approve": "Одобрить", "Attach": "Прикрепить", "Block": "Заблокировать", "Browser": "Браузер",
    "Cancel": "Отмена", "Change password…": "Сменить пароль…", "Check my progress": "Проверить прогресс",
    "Clear notes": "Очистить уведомления", "Close": "Закрыть", "Close without saving?": "Закрыть без сохранения?",
    "Computer: ": "Компьютер: ", "Configure": "Настроить", "Connecting…": "Подключение…",
    "Create account": "Создать учётную запись", "Create an account": "Создать учётную запись",
    "Dark": "Тёмная", "Light": "Светлая", "Delete": "Удалить", "Delete ": "Удалить ", "Delete chat": "Удалить чат",
    "Delete conversation": "Удалить переписку", "Discard": "Отменить", "Discard them?": "Отменить их?",
    "Download": "Скачать", "Downloading…": "Скачивание…", "Earlier versions": "Прежние версии",
    "Files": "Файлы", "Files in messages are switched off.": "Файлы в сообщениях отключены.",
    "Files — ": "Файлы — ", "Help": "Справка", "I already have an account": "У меня уже есть учётная запись",
    "Install": "Установить", "Install ": "Установить ", "Installed ": "Установлено ", "Launcher": "Приложения",
    "Leave": "Выйти", "Lessons": "Уроки", "Load": "Загрузить", "Loaded.": "Загружено.", "Loading…": "Загрузка…",
    "Log in": "Войти", "Log out": "Выйти", "Look around as a guest": "Осмотреться как гость",
    "Marketplace": "Магазин плагинов", "Message": "Сообщение", "Messages": "Сообщения", "Minimise": "Свернуть",
    "Move ": "Переместить ", "Move to Trash": "В корзину", "Name:": "Имя:", "New": "Новое",
    "New file": "Новый файл", "New folder": "Новая папка", "New message": "Новое сообщение",
    "New name for ": "Новое имя для ", "Next": "Далее",
    "No conversations yet. Press New.": "Переписок пока нет. Нажмите «Новое».",
    "No earlier versions of this file.": "У этого файла нет прежних версий.",
    "No notifications.": "Уведомлений нет.",
    "No pictures yet. Upload some from Files.": "Картинок пока нет. Загрузите их из «Файлов».",
    "Nothing found.": "Ничего не найдено.", "Nothing loaded.": "Ничего не загружено.",
    "Notifications": "Уведомления", "Open": "Открыть", "Open in new tab": "Открыть в новой вкладке",
    "Open…": "Открыть…", "Password": "Пароль", "Photos": "Фото",
    "Pick a chapter on the left, or search.": "Выберите раздел слева или воспользуйтесь поиском.",
    "Pick a plugin.": "Выберите плагин.",
    "Pictures in your folder (png, jpg, gif, webp, bmp)": "Картинки в вашей папке (png, jpg, gif, webp, bmp)",
    "Plugin permissions": "Разрешения плагинов", "Plugins": "Плагины",
    "Plugins from the public library. Official ones are starred.": "Плагины из общедоступной библиотеки. Официальные отмечены звёздочкой.",
    "Reconnect": "Подключиться снова", "Refresh": "Обновить", "Remove ": "Удалить ",
    "Remove the conversation with ": "Удалить переписку с ", "Removed.": "Удалено.", "Rename": "Переименовать",
    "Restore": "Восстановить", "Restored to Shared/": "Восстановлено в Shared/", "Restored.": "Восстановлено.",
    "Revoke": "Отозвать", "Save": "Сохранить", "Save as": "Сохранить как", "Save as…": "Сохранить как…",
    "Save to my folder": "Сохранить в мою папку", "Saved as ~/": "Сохранено как ~/", "Saved.": "Сохранено.",
    "Search": "Поиск", "Search the guide, e.g. quota or backup": "Поиск по справке, например quota или backup",
    "Search your files": "Поиск по вашим файлам", "Search your files and Shared (names and text)": "Поиск по вашим файлам и Shared (имена и текст)",
    "Send": "Отправить", "Settings": "Настройки", "Shared": "Общая папка",
    "Shared TerminalOS — log in with your account": "Общий TerminalOS — войдите со своей учётной записью",
    "Standard account": "Обычная учётная запись", "Start": "Начать", "Terminal": "Терминал",
    "Terminal — ": "Терминал — ", "TerminalOS web desktop": "Веб-рабочий стол TerminalOS", "Text": "Текст",
    "TextEdit": "Редактор", "TextEdit — ": "Редактор — ", "That file is too big (": "Файл слишком большой (",
    "That file is too big to upload (": "Файл слишком большой для загрузки (", "The Trash is empty.": "Корзина пуста.",
    "The connection was closed.": "Соединение закрыто.", "The host refused the connection.": "Сервер отклонил соединение.",
    "The user guide is not installed next to the program.": "Руководство пользователя не установлено рядом с программой.",
    "Theme": "Тема", "There are no lessons on this computer.": "На этом компьютере нет уроков.",
    "These choices are kept in this browser.": "Эти настройки хранятся в этом браузере.",
    "This folder is empty.": "Эта папка пуста.", "This host: ": "Этот сервер: ", "Trash": "Корзина",
    "Trash of Shared": "Корзина Общей папки", "Type an address first.": "Сначала введите адрес.",
    "Type at least 2 letters.": "Введите хотя бы 2 буквы.", "Unblock": "Разблокировать",
    "Unsafe host: ": "Небезопасный сервер: ", "Unsaved changes": "Несохранённые изменения",
    "Untitled": "Без названия", "Update": "Обновить", "Update ": "Обновить ", "Upload": "Загрузить",
    "User": "Пользователь", "User name": "Имя пользователя", "Versions": "Версии", "Wallpaper": "Обои",
    "You are connected to ": "Вы подключены к ", "You blocked ": "Вы заблокировали ",
    "You have been logged out.": "Вы вышли из системы.",
    "You have not answered any permission question yet.": "Вы пока не отвечали ни на один вопрос о разрешениях.",
    "not connected": "нет соединения", "the connection closed": "соединение закрыто", "that did not work": "не получилось",
    "Address, e.g. wikipedia.org": "Адрес, например wikipedia.org",
    " (plugin)": " (плагин)", " — plugin": " — плагин", " — installed": " — установлено",
    " — update available": " — есть обновление", " — waiting to be delivered": " — ожидает доставки",
    "Language": "Язык", "Language: ": "Язык: ", "English": "English", "Русский": "Русский",
    "Log in to this shared TerminalOS": "Войдите в этот общий TerminalOS", "log in first": "сначала войдите",
    "Authentication failed.": "Не удалось войти.", "Too many failed logins. Disconnecting.": "Слишком много неудачных входов. Соединение разорвано.",
    "Administrator (administration is only possible on the computer itself).": "Администратор (администрирование возможно только на самом компьютере).",
    "What you allowed sandboxed plugins to do. A plugin asks the first time you load it; revoking stops it.":
        "Что вы разрешили плагинам в песочнице. Плагин спрашивает при первой загрузке; отзыв останавливает его.",
    "Commands that change the system, run code or start programs are not available in shared sessions.":
        "Команды, меняющие систему, запускающие код или программы, недоступны в общих сеансах.",
    "Dock": "Док", "Keyboard": "Клавиатура", "Done": "Готово", "OK": "ОК", "Yes": "Да", "No": "Нет", "Error": "Ошибка",
    "Open Files": "Открыть Файлы", "Edit": "Правка", "File": "Файл", "View": "Вид", "Window": "Окно",
    "Quit": "Выйти", "Back": "Назад", "Forward": "Вперёд", "Reload": "Обновить", "Go": "Перейти", "Stop": "Стоп",
    "Name": "Имя", "Size": "Размер", "Modified": "Изменено", "Folder": "Папка", "Copy": "Копировать", "Paste": "Вставить",
    "Cut": "Вырезать", "Select all": "Выделить всё", "Find": "Найти", "Apply": "Применить", "Reset": "Сбросить",
    "Enable": "Включить", "Disable": "Выключить", "Enabled": "Включено", "Disabled": "Выключено", "Allow": "Разрешить",
    "Deny": "Запретить", "Continue": "Продолжить", "Create": "Создать", "Add": "Добавить", "Remove": "Удалить",
    "Clear": "Очистить", "Status": "Состояние", "Security": "Безопасность", "Hosting": "Хостинг", "Config": "Конфигурация",
    "Commands": "Команды", "Users": "Пользователи", "General": "Основные", "Display": "Экран", "Sounds": "Звуки",
    "Dock and menu bar": "Док и строка меню", "Log out…": "Выйти…", "Shut down": "Выключить", "Restart": "Перезапустить",
}
# Messages that carry a name or a number: (regex over the English text, Russian template with \1 \2).
I18N_RU_PATTERNS = [
    (r"^Account '(.+)' created\.$", r"Учётная запись «\1» создана."),
    (r"^'(.+)' is the default administrator\.$", r"«\1» — главный администратор."),
    (r"^This system has reached its limit of (\d+) accounts\.$", r"В системе достигнут предел в \1 учётных записей."),
    (r"^Invalid username \(ASCII letters and digits only, max (\d+)\)\.$", r"Недопустимое имя (только латинские буквы и цифры, не более \1 знаков)."),
    (r"^ls: (.+)$", r"ls: \1"),
    (r"^\[chat\] (\d+) unread$", r"[чат] непрочитанных: \1"),
    (r"^Hello, (.+)$", r"Здравствуйте, \1"),
]
I18N_RU.update({
    "choose which plugin commands you want": "выбрать, какие команды плагинов нужны",
    "choose which plugin commands you want (also Settings > Commands)": "выбрать, какие команды плагинов нужны (также Настройки > Команды)",
    "load a plugin the administrator approved": "загрузить плагин, одобренный администратором",
    "change your password": "сменить пароль", "who is logged in": "кто вошёл", "end the connection": "завершить соединение",
    "(administrators) log in as root with your own password": "(администраторы) войти как root со своим паролем",
    "see / change who is an administrator": "посмотреть / изменить список администраторов",
    "show / change / reset the root password": "показать / сменить / сбросить пароль root",
    "Boot Guard: check / log / re-trust the boot files": "Boot Guard: проверить / журнал / заново доверять файлам загрузки",
    "settings in config.cf (a change needs 'boot seal' to take effect)": "настройки в config.cf (изменение вступает в силу после 'boot seal')",
    "shared hosting: let people connect over the network": "общий хостинг: пустить людей по сети",
    "change your password (administrators: reset another user's)": "сменить пароль (администраторы: сбросить чужой)",
    "(administrators) run ONE command as root; asks your password": "(администраторы) выполнить ОДНУ команду от root; спросит ваш пароль",
    "change your user name (administrators: another user's)": "сменить своё имя (администраторы: чужое)",
    "execute a Python script (NOT a security sandbox:": "выполнить скрипт Python (это НЕ изолированная среда:",
    "full host access; 'pm flash' in a script asks you first)": "полный доступ к машине; 'pm flash' в скрипте спросит вас)",
    "drop into a Python REPL (same warning as 'run')": "открыть консоль Python (то же предупреждение, что у 'run')",
    "manage packages ": "управление пакетами ",
    "text browser; built-in pages and localhost:8080": "текстовый браузер; встроенные страницы и localhost:8080",
    "are fetched live, other names use mock pages": "загружаются по-настоящему, остальные имена — учебные страницы",
    "load a student plugin that can register new": "загрузить учебный плагин, который может добавлять",
    "commands via register_command(name, handler, help_text)": "команды через register_command(name, handler, help_text)",
    "(interactive sessions only, not from 'run')": "(только в интерактивных сеансах, не из 'run')",
    "who is logged in (here and over the network)": "кто вошёл (здесь и по сети)",
    "Plugin Manager": "менеджер плагинов", "pinned plugins auto-restore on YOUR next login": "закреплённые плагины загрузятся при вашем следующем входе",
    "open the desktop (gui.py) on top of this session": "открыть рабочий стол (gui.py) поверх этого сеанса",
    "(default administrator) back up everything and start from an empty system": "(главный администратор) сделать копию всего и начать с чистой системы",
    "(root only)": "(только root)",
})


_HELP_LINE = re.compile(r"^(\s+\S.*?\S)(\s{2,})(\S.*)$")
_HELP_CONT = re.compile(r"^(\s{10,})(\S.*)$")
_I18N_PATTERNS = [(re.compile(p), r) for p, r in I18N_RU_PATTERNS]
_I18N_PREFIXES = sorted((k for k in I18N_RU if k[-1:] in (" ", ":", "—")), key=len, reverse=True)


def tr(text, lang="en"):
    """The text in the language `lang` ('en' returns it unchanged). Unknown text stays as it is; never raises."""
    if lang != "ru" or not isinstance(text, str) or not text:
        return text
    hit = I18N_RU.get(text)
    if hit is not None:
        return hit
    stripped = text.rstrip("\n")
    if stripped != text:
        return tr(stripped, lang) + text[len(stripped):]
    for rx, repl in _I18N_PATTERNS:
        m = rx.match(text)
        if m:
            return m.expand(repl)
    m = _HELP_LINE.match(text)                         # help lines: "  name <args>     description" -> translate the description
    if m:
        rt = I18N_RU.get(m.group(3).strip())
        if rt is not None:
            return m.group(1) + m.group(2) + rt
    m = _HELP_CONT.match(text)
    if m:
        rt = I18N_RU.get(m.group(2).strip())
        if rt is not None:
            return m.group(1) + rt
    for key in _I18N_PREFIXES:
        if text.startswith(key) and len(text) > len(key):
            return I18N_RU[key] + text[len(key):]
    return text


HIDDEN_CONFIG = frozenset({"chat_hostname"})     # shown only by `config get <key>` and Settings > Config (never in lists, logs or messages)


DOCS_FILE = "How to Use TerminalOS.txt"           # the user guide shipped next to the program: what `docs` and the Help app search


def docs_sections():
    """[(heading, paragraph)] of the user guide: every blank-line separated paragraph with the heading it sits under."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), DOCS_FILE)
    try:
        with open(path, "r", encoding="utf-8") as f:
            text = f.read(400 * 1024)
    except OSError:
        return []
    out, heading = [], "TerminalOS"
    for block in re.split(r"\n\s*\n", text):
        block = block.strip("\n")
        if not block.strip():
            continue
        first = block.split("\n", 1)[0]
        if first.startswith("#"):
            heading = first.lstrip("# ").strip()
            block = block.split("\n", 1)[1] if "\n" in block else ""
            if not block.strip():
                continue
        out.append((heading, block.replace("**", "")))
    return out


def docs_headings():
    seen, out = set(), []
    for heading, _text in docs_sections():
        if heading not in seen:
            seen.add(heading)
            out.append(heading)
    return out


def docs_search(query, limit=8):
    """Paragraphs of the guide that contain every word of `query` (best first: heading matches count double)."""
    words = [w for w in re.split(r"\s+", str(query).lower().strip()) if w][:6]
    if not words:
        return []
    scored = []
    for heading, text in docs_sections():
        low, head = text.lower(), heading.lower()
        if all(w in low or w in head for w in words):
            scored.append((-(sum(low.count(w) for w in words) + 3 * sum(head.count(w) for w in words)), len(scored), heading, text))
    scored.sort()
    return [(h, t) for _s, _i, h, t in scored[:limit]]


def _version_tuple(text):
    try:
        return tuple(int(x) for x in str(text).strip().lstrip("v").split("."))
    except ValueError:
        return (0,)


def config_value(key, text):
    """Check one config.cf value. Returns (True, typed_value) or (False, reason)."""
    kind, default, lo, hi = CONFIG_SPEC[key]
    text = str(text).strip()
    if kind == "int":
        try:
            n = int(text)
        except ValueError:
            return False, f"'{text[:20]}' is not a whole number"
        if not lo <= n <= hi:
            return False, f"must be between {lo} and {hi}"
        return True, n
    if kind == "bool":
        if text.lower() in ("true", "yes", "on", "1"):
            return True, True
        if text.lower() in ("false", "no", "off", "0"):
            return True, False
        return False, "must be true or false"
    if kind == "host":                       # a host name or domain name (letters, digits, '-', '.'), or empty
        if text == "" or re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", text):
            return True, text.lower()
        return False, "a host or domain name (letters, digits, - and .), or empty"
    if kind == "word":                       # letters, digits and '-', or empty
        if text == "" or re.fullmatch(r"[A-Za-z0-9-]{1,32}", text):
            return True, text.lower()
        return False, "letters, digits and - only (at most 32), or empty"
    if kind == "names":                      # a comma list of built-in app names ("" = only the Launcher)
        wanted = {name.lower(): name for name in lo}
        names = []
        for part in text.split(","):
            part = part.strip()
            if not part:
                continue
            if part.lower() not in wanted:
                return False, "'%s' is not a built-in app (%s)" % (_clean_text(part, 20), ", ".join(lo))
            if wanted[part.lower()] not in names:
                names.append(wanted[part.lower()])
        return True, ",".join(names)
    if text.lower() in lo:
        return True, text.lower()
    return False, "must be one of: " + ", ".join(lo)


def config_file_of(key):
    """Which file a setting lives in: hosting.cf for HOSTING_SPEC, config.cf for the rest."""
    return HOSTING_FILE if key in HOSTING_SPEC else CONFIG_FILE


def parse_config(text, only=None):
    """config.cf / hosting.cf are `key = value` lines; '#' starts a comment. Returns (values, problems); a bad
    line is reported and ignored (that key keeps its default). `only` = the file name: a setting that belongs to
    the other file is reported."""
    values, problems = {}, []
    for number, raw in enumerate(str(text).splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if "=" not in line:
            problems.append(f"line {number}: expected  key = value")
            continue
        key, val = (part.strip() for part in line.split("=", 1))
        key = key.lower()
        if key not in CONFIG_SPEC:
            problems.append(f"line {number}: unknown setting '{_clean_text(key, 30)}'")
            continue
        if only is not None and config_file_of(key) != only:
            problems.append(f"line {number}: {key} belongs in {config_file_of(key)}")
            continue
        ok, parsed = config_value(key, val)
        if ok:
            values[key] = parsed
        else:
            problems.append(f"line {number}: {key}: {parsed}")
    return values, problems


def config_with(text, key, value_text):
    """The text of config.cf with `key` set to `value_text` (comments and other lines are kept)."""
    lines, done = str(text).splitlines(), False
    for i, raw in enumerate(lines):
        head = raw.split("#", 1)[0]
        if "=" in head and head.split("=", 1)[0].strip().lower() == key:
            if not done:
                comment = raw.split("#", 1)[1] if "#" in raw else None
                lines[i] = f"{key} = {value_text}" + (f"   #{comment}" if comment else "")
                done = True
            else:
                lines[i] = "# " + raw                     # a duplicate line would override the new value
    if not done:
        lines.append(f"{key} = {value_text}")
    return "\n".join(lines) + "\n"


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
        # 1) explicit marker: the command came from a `run` script, a plugin's terminal_run() or a GUI app
        #    (Terminal.execute_automated). Nothing a script or app prints or returns can clear it.
        if self._terminal._automated_depth() > 0:
            return True
        # 2) best-effort heuristic only: code that runs in-process can evade it.
        # It is a courtesy prompt, not a security boundary (see module notes).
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
        return self._terminal.execute_automated(line, capture=True)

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

        # Scripts, plugins and GUI apps may use `pm`, but whatever loads or removes plugin code asks the
        # person at the keyboard first (the question goes to the real input, never to the script).
        # `pin` has its own Y/N question; list / status / audit only read.
        if sub in GATED_PM_SUBCOMMANDS and not self._gate_automated_call(description):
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

    def _load_plugin_source(self, filename):
        """The text of the plugin to flash, or None (after saying why). Local sessions: a file inside the
        user's own folder (folder boundary). RemotePluginManager: only an approved file, checked by hash."""
        resolved_path = self._resolve_path(filename)
        if resolved_path is None:
            return None
        if not os.path.isfile(resolved_path):
            print(f"pm flash: file not found: {filename}")
            return None
        try:
            with open(resolved_path, "rb") as f:
                data = f.read(2_000_001)
        except OSError as e:
            print(f"pm flash: {e.strerror}")
            return None
        if len(data) > 2_000_000:
            print("pm flash: the plugin is too big.")
            return None
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            print("pm flash: the plugin is not a UTF-8 text file.")
            return None
        self._last_digest = hashlib.sha256(data).hexdigest()
        return text

    def _make_path_helpers(self, source_name):
        """The folder helpers a flashed plugin gets (it still runs in-process; these just make the right thing easy):
        plugin_dir(shared=False) -> a private data folder of this plugin for the logged-in user
                                    (shared=True: one folder for the plugin's users, e.g. a mailbox)
        user_home()              -> the logged-in user's home folder
        resolve_path(name)       -> a path inside the user's home (folder boundary applies; None + message if not)"""
        term = self._terminal
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(source_name))[:60].lstrip(".") or "plugin"

        def user_home():
            if term.current_user is None:
                raise RuntimeError("not logged in")
            return term._user_home(term.current_user)

        def plugin_dir(shared=False):
            if term.current_user is None:
                raise RuntimeError("not logged in")
            base = (os.path.join(term.home_root, ".plugin_shared") if shared
                    else os.path.join(user_home(), ".plugin_data"))
            path = os.path.join(base, safe)
            os.makedirs(path, mode=0o700, exist_ok=True)
            return path

        return plugin_dir, user_home, term._resolve
    # ------------------------------------------------------------------ flash

    def _handle_flash(self, rest):
        if len(rest) < 1:
            print("usage: pm flash <filename>")
            return
        filename = rest[0]

        if self._terminal.current_user is None:
            print("pm flash: you must be logged in to flash a plugin.")
            return
        if not filename.endswith(".py"):
            print("pm flash: target must be a .py file.")
            return

        self._last_digest = None
        plugin_code = self._load_plugin_source(filename)
        if plugin_code is None:
            return

        nested_registered = []
        terminal = self._terminal
        mode = terminal.plugin_mode(os.path.basename(filename), self._last_digest)
        if mode == "refused":
            print(f"pm flash: '{os.path.basename(filename)}' is not an approved plugin on this host (see: pm list).")
            return
        if mode == "sandbox":
            self._flash_sandboxed(filename, plugin_code)
            return

        source_name = os.path.basename(filename)
        nested_register_command = terminal._make_register_command(
            "pm flash", nested_registered, source_name)
        nested_apps = []
        nested_register_app = terminal._make_register_app("pm flash", nested_apps, source_name)

        def nested_require_root(label):
            return terminal._require_root(label)

        plugin_dir, user_home, resolve_path = self._make_path_helpers(source_name)
        nested_globals = {
            "plugin_dir": plugin_dir,
            "user_home": user_home,
            "resolve_path": resolve_path,
            "register_command": nested_register_command,
            "register_app": nested_register_app,
            "terminal_run": self._terminal_run,
            "key_list": list(KEY_POOL),
            "require_root": nested_require_root,
            "request_gui": terminal._make_request_gui(os.path.basename(filename)),
            "__builtins__": __builtins__,
        }

        print(f"pm flash: loading '{filename}'...")
        try:
            exec(plugin_code, nested_globals)
        except Exception as e:
            print(f"pm flash: plugin error: {type(e).__name__}: {e}")
            return

        self.flashed_via_pm.append(filename)
        terminal.flashed_plugins.append(os.path.basename(filename))
        if nested_registered:
            print(f"pm flash: registered new command(s): {', '.join(nested_registered)}")
        if nested_apps:
            print(f"pm flash: registered new app(s): {', '.join(nested_apps)}")
        if not nested_registered and not nested_apps:
            print("pm flash: plugin ran, but registered no new commands.")

    def _flash_sandboxed(self, filename, plugin_code):
        """Load a plugin nobody approved into its own locked-down process (sandbox.py). Its commands appear like
        any other plugin command; apps, root and permission shells need an approved plugin."""
        terminal = self._terminal
        source_name = os.path.basename(filename)
        try:
            layer = _load_sandbox_layer()
        except ImportError as e:
            print(f"pm flash: the plugin sandbox is not available ({e}); the plugin was NOT loaded.")
            return
        granted = terminal.plugin_permissions(source_name, plugin_code)
        if granted is None:
            return
        if "outside-sandbox" in granted and not getattr(terminal, "_perm_redispatch", False):
            print("pm flash: you allowed this plugin to run outside the sandbox; loading it that way ...")
            terminal._perm_redispatch = True
            try:
                self._handle_flash([filename])
            finally:
                terminal._perm_redispatch = False
            return
        old = terminal._sandboxes.pop(source_name, None)
        if old is not None:
            old.close()
            terminal._drop_apps_of(source_name)
        if len(terminal._sandboxes) >= terminal.config["sandbox_workers"]:
            print(f"pm flash: at most {terminal.config['sandbox_workers']} sandboxed plugins at once; close one first (logout ends them all).")
            return
        print(f"pm flash: loading '{filename}' in the plugin sandbox (read-only, no programs, no network)...")
        sp = layer.SandboxedPlugin(terminal, source_name, plugin_code, terminal._user_home(terminal.current_user), granted=granted)
        registered = []
        register = terminal._make_register_command("pm flash", registered, source_name)

        def on_register(name, help_text):
            register(name, lambda args, _n=name: sp.call(_n, args), help_text)
        sp.on_register = on_register
        registered_apps = []
        if "apps" in granted:
            register_app = terminal._make_register_app("pm flash", registered_apps, source_name)
            sp.on_app = lambda name, icon, color, size: register_app(name, sp.make_builder(name), icon, color, size)
            rt = getattr(terminal, "tk_runtime", None)
            if rt is not None:                               # the browser desktop: batches go to the page (checked first)
                sp.tk_sink = lambda w, batch: rt.emit_raw({"ev": "tk", "w": w, "a": batch})
        ok, err = sp.start()
        if not ok:
            sp.close()
            print(f"pm flash: plugin error: {err}")
            return
        terminal._sandboxes[source_name] = sp
        terminal._plugin_trust[source_name] = "sandbox"
        self.flashed_via_pm.append(filename)
        terminal.flashed_plugins.append(source_name)
        if registered:
            print(f"pm flash: registered new command(s): {', '.join(registered)}  [sandboxed: {sp.layers}]")
        elif not registered_apps:
            print("pm flash: plugin ran, but registered no new commands.")
        if registered_apps:
            print(f"pm flash: registered app(s): {', '.join(registered_apps)}  [sandboxed]")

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
            if name.startswith(".") and name not in (".passwd", ADMINS_FILE, ROOT_PW_FILE,
                                                     BOOT_SEAL_FILE, BOOT_LOG_FILE,
                                                     PERMANENT_REGISTRY_FILE):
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


class RemotePluginManager(PluginManager):
    """`pm` in a remote session. A visitor cannot load their own code: only plugins that an administrator approved
    with `host approve` (by file hash) can be flashed, by name. The administrator's copy is what runs."""
    ALLOWED = ("flash", "list", "status")

    def __call__(self, args):
        self.call_count += 1
        sub = args[0].lower() if args else ""
        if sub not in self.ALLOWED:
            print("pm: in a remote session only 'pm flash <approved plugin>', 'pm list' and 'pm status' are available.")
            return
        {"flash": self._handle_flash, "list": self._handle_list, "status": self._handle_status}[sub](args[1:])

    def _load_plugin_source(self, filename):
        entry = self._terminal.approved_host_plugins().get(filename)
        if entry is None and self._terminal.config["host_user_plugins"] == "sandbox" and filename.endswith(".py"):
            return PluginManager._load_plugin_source(self, filename)       # the visitor's own file: it will run in the sandbox
        if entry is None:
            registry = os.path.join(self._terminal.home_root, HOST_PLUGINS_FILE)
            if os.path.exists(registry) and not os.access(registry, os.R_OK):
                print("pm flash: the approval list exists but this server cannot read it (wrong file owner); tell the administrator.")
                return None
            print(f"pm flash: '{_clean_text(filename, 40)}' is not an approved plugin on this host (see: pm list).")
            return None
        try:
            with open(entry["path"], "rb") as f:
                data = f.read()
        except OSError:
            print("pm flash: the approved plugin is not available any more; tell the administrator.")
            return None
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            print("pm flash: the approved plugin has been changed since it was approved; it is refused.")
            return None
        self._last_digest = entry["sha256"]
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return None

    def _handle_list(self, rest):
        approved = self._terminal.approved_host_plugins()
        if not approved:
            print("pm list: the administrator has not approved any plugin for remote sessions.")
            return
        print(f"{'APPROVED PLUGIN':<34} STATE")
        print("-" * 46)
        for name in sorted(approved):
            print(f"{name:<34} {'loaded' if name in self.flashed_via_pm else 'not loaded'}")
        print("Load one with: pm flash <name>")


class Terminal:
    def __init__(self, remote=False):
        self.remote = bool(remote)        # True: a shared-hosting session (see remote_session): restricted commands
        self._guard_blocked = False       # True: a privilege file exists but this user cannot read it (see _boot_guard_check)
        self.tk_runtime = None            # the browser desktop's webtk.Runtime (sandboxed plugins' app windows are relayed through it)
        self.web_apps = False             # True in a browser-desktop session: approved plugins may register apps (drawn by webtk.py)
        self._chat_seen = None            # mtime of the user's message file when the last [chat] notice was considered
        self.live = False                 # True during "Try TerminalOS": a throw-away guest world (see enter_live_mode)
        self._live_saved = None
        self._ctl_fd = None               # remote: the pipe to the hosting server (login / failure / echo events)
        self.__root_pw_b64 = b"Y29tcHV0ZXIx"
        self.__ram_key = random.choice(KEY_POOL)

        self.home_root = os.path.abspath("./home")
        os.makedirs(self.home_root, exist_ok=True)

        self.passwd_path = os.path.join(self.home_root, ".passwd")
        self.admins_path = os.path.join(self.home_root, ADMINS_FILE)
        self.root_pw_path = os.path.join(self.home_root, ROOT_PW_FILE)
        self._lock = threading.RLock()    # users / admins / root-password changes may come from the GUI thread
        self._ctx = threading.local()     # per-thread: is a script / plugin / GUI app running a command?

        self.seal_path = os.path.join(self.home_root, BOOT_SEAL_FILE)
        self.boot_log_path = os.path.join(self.home_root, BOOT_LOG_FILE)
        self.boot_alerts = []             # Boot Guard warnings found at start-up (shown on the login screen)

        self.config = dict(CONFIG_DEFAULTS)      # config.cf values in force (defaults until it is sealed / valid)
        self.config_problems = []
        self.config_trusted = True
        self.users = {}
        self.admins = []                  # admins[0] is the default admin (the first account created)
        self._load_users()
        self._boot_guard_check()          # BEFORE admins / root password are trusted: undo out-of-band edits
        self._load_config()               # config.cf counts only while it matches the Boot Guard seal
        self._ensure_all_user_dirs()
        self._load_admins()
        if not self.remote:               # a remote session only READS the seal; the host process owns it
            self._boot_guard_finish()

        self.system_name = self._load_system_name()
        self.current_user = None
        self.cwd = self.home_root
        self.hostname = self.system_name
        self.running = True

        self.flashed_plugins = []
        self.command_help = {}
        self.plugin_commands = set()      # names registered by plugins (cleared on user change)
        self.gui_apps = {}                # GUI apps registered by plugins: name -> spec (cleared on user change)
        self._sandboxes = {}              # plugin file -> sandbox.SandboxedPlugin (an unapproved plugin's own process)
        self._plugin_trust = {}           # plugin file -> "sandbox" | "trusted" (how it was loaded)
        self._plugin_pool = {}            # (plugin file, command name) -> (handler, help): every command a plugin registered
        self._plugin_order = []           # the same keys in registration order (the last enabled one wins a name clash)
        self._cmd_prefs = None            # the logged-in user's choices (see load_command_prefs)
        self._prefs_user = None
        self.on_apps_changed = None       # set by the desktop (gui.py) to refresh its Dock
        self.on_launch_app = None         # set by the desktop: open a plugin app by name (GUI thread safe)
        self.desktop_active = False       # True while the desktop is on top of this Terminal
        self._gui_request = None          # a plugin asked for GUI mode and the user said yes (opens after the command)
        self._gui_refused = set()         # plugins whose GUI request the user declined (not asked again this session)
        self._dummy_hash = None           # hash checked for names that do not exist (see verify_password)
        self._failed_logins = {}          # username -> (failure_count, locked_until_monotonic)
        self._venv_locks = {}             # username -> Lock: one venv build at a time per user
        self._venv_guard = threading.Lock()

        self._plugin_manager = PluginManager(self)

        self.commands = {
            "help": self._cmd_help,
            "whoami": self._cmd_whoami,
            "lang": self._cmd_lang,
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
            "passwd": self._cmd_passwd,
            "sudo": self._cmd_sudo,
            "rename": self._cmd_rename,
            "admin": self._cmd_admin,
            "rootpw": self._cmd_rootpw,
            "boot": self._cmd_boot,
            "config": self._cmd_config,
            "commands": self._cmd_commands,
            "who": self._cmd_who,
            "factory": self._cmd_factory,
            "sysbackup": self._cmd_backup,
            "market": self._cmd_market,
            "update": self._cmd_update,
            "host": self._cmd_host,
            "doctor": self._cmd_doctor,
            "docs": self._cmd_docs,
            "totp": self._cmd_totp,
            "chat": self._cmd_chat,
            "sysstat": self._cmd_sysstat,
            "quota": self._cmd_quota,
            "trash": self._cmd_trash,
            "find": self._cmd_find,
            "lesson": self._cmd_lesson,
            "plugin": self._cmd_plugin,
            "notify": self._cmd_notify,
            "versions": self._cmd_versions,
            "purge": self._cmd_purge,
            "surf": self._cmd_surf,
            "clear": self._cmd_clear,
            "gui": self._cmd_gui,
            "pm": self._plugin_manager,
            "exit": self._cmd_exit,
        }
        self.command_help["pm"] = (
            "Manage, audit, inspect, flash, pin (auto-restore on login), and "
            "unpin active system plugin states, with antivirus interception"
        )
        self.command_help.update({
            "lang": "the language: lang | lang en | lang ru | lang default (Settings > Appearance in the desktop)",
            "find": "search the names and text of your files and of Shared",
            "trash": "the Trash of Shared: trash | trash restore <id> | trash empty (administrators)",
            "versions": "earlier versions of a file in Shared: versions <file> [restore <version>]",
            "lesson": "learn by doing: lesson | lesson start <name> | lesson check",
            "plugin": "write a plugin: plugin new <name> | check <file> | pack <file>",
            "notify": "your notifications: notify | notify add <text> | notify clear",
        })
        # Built-in command names can never be replaced by plugins.
        self._builtin_commands = frozenset(self.commands) | {"flash"}   # "flash" is now `pm flash`; the name stays reserved
        if self.remote:
            for name in REMOTE_BLOCKED:
                self.commands.pop(name, None)
            self._plugin_manager = RemotePluginManager(self)
            self.commands["pm"] = self._plugin_manager
            try:
                self._ctl_fd = int(os.environ.get("TERMINALOS_CTL_FD", ""))
            except ValueError:
                self._ctl_fd = None

    # ------------------------------------------------------------------ utils
    @staticmethod
    def _valid_username(name):
        """ASCII letters/digits only, 1..MAX_USERNAME_LEN chars. Used everywhere
        a username becomes part of a path, so '..', '/', unicode tricks etc.
        can never reach the filesystem."""
        return (isinstance(name, str) and 0 < len(name) <= MAX_USERNAME_LEN
                and name.isascii() and name.isalnum())

    @classmethod
    def _new_username_ok(cls, name):
        """A name for a NEW or renamed account: the same rules plus lowercase only (older accounts with capitals keep working)."""
        return cls._valid_username(name) and name == name.lower()

    @staticmethod
    def _strip_control(text):
        """Remove terminal control characters (ESC, CR, BEL, C1 ...) but keep
        newline and tab, so remote/untrusted text cannot drive the terminal."""
        return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", str(text))

    # ---- password hashing (legacy format is upgraded automatically on login)
    @staticmethod
    def _legacy_hash(pw):
        return hashlib.sha256(("ts$" + pw).encode()).hexdigest()

    @staticmethod
    def _make_hash(pw):
        # PBKDF2 exists in every Python build (scrypt does not, e.g. the macOS
        # system Python), so accounts work whichever interpreter starts the app.
        salt = os.urandom(16)
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 600_000, dklen=32)
        return f"pbkdf2${salt.hex()}${dk.hex()}"

    def _verify_hash(self, stored, pw):
        """Returns (ok, needs_upgrade)."""
        try:
            if stored.startswith("scrypt$") or stored.startswith("pbkdf2$"):
                kind, salt_hex, dk_hex = stored.split("$")
                salt = bytes.fromhex(salt_hex)
                if kind == "scrypt":
                    if not hasattr(hashlib, "scrypt"):
                        return False, False
                    dk = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
                else:
                    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 600_000, dklen=32)
                return hmac.compare_digest(dk.hex(), dk_hex), False
            ok = hmac.compare_digest(stored, self._legacy_hash(pw))
            return ok, ok
        except (ValueError, TypeError):
            return False, False

    def verify_password(self, name, pw):
        """Password check with a per-account lockout (online-guessing defence).
        Prints nothing. Returns (ok, message); message is '' on success."""
        with self._lock:
            now = time.monotonic()
            count, locked_until = self._failed_logins.get(name, (0, 0.0))
            if locked_until > now:
                return False, f"Too many failed attempts. Try again in {int(locked_until - now) + 1}s."
            stored = self.users.get(name)
            if stored is None:
                # an unknown name behaves exactly like a known one (same work, same lockout, same message), so
                # nobody can find out which accounts exist by trying names
                if self._dummy_hash is None:
                    self._dummy_hash = self._make_hash(secrets.token_hex(8))
                self._verify_hash(self._dummy_hash, pw)
                if len(self._failed_logins) < 2000 or name in self._failed_logins:
                    count += 1
                    if count >= self.config["login_max_failures"]:
                        self._failed_logins[name] = (0, now + self.config["login_lock_seconds"])
                    else:
                        self._failed_logins[name] = (count, 0.0)
                return False, "Authentication failed."
            ok, upgrade = self._verify_hash(stored, pw)
            if ok:
                self._failed_logins.pop(name, None)
                if upgrade:
                    try:
                        with self._accounts_txn():
                            if name in self.users:
                                self.users[name] = self._make_hash(pw)
                                self._save_users()
                    except OSError:
                        pass
                return True, ""
            count += 1
            if count >= self.config["login_max_failures"]:
                self._failed_logins[name] = (0, now + self.config["login_lock_seconds"])
            else:
                self._failed_logins[name] = (count, 0.0)
            return False, "Authentication failed."

    def _check_login(self, name, pw):
        """verify_password() that prints the failure reason. True only on success."""
        ok, message = self.verify_password(name, pw)
        if message:
            print(message)
        return ok

    # ----------------------------------------------------------------- config
    def _config_path(self, filename=CONFIG_FILE):
        return os.path.join(self._code_dir(), filename)

    def _load_config(self):
        """Read config.cf and hosting.cf, but ONLY while each matches the Boot Guard seal (or no seal exists yet =
        first start). An edited, unsealed file is ignored (built-in defaults apply) until an administrator reviews
        it and runs `boot seal`, so changing the settings needs an administrator, not just a text editor."""
        self.config = dict(CONFIG_DEFAULTS)
        self.config_problems = []
        self.config_trusted = True
        seal = self._read_seal()
        for filename in CONFIG_FILES:
            text = self._read_text_or_none(self._config_path(filename))
            if text is None:
                continue
            if isinstance(seal, dict):
                sealed = seal["code"].get(filename, "absent")
                if sealed != self._sha256_file(self._config_path(filename)):
                    self.config_trusted = False
                    self.boot_alerts.append(
                        f"{filename} is not sealed: its settings are ignored and the defaults apply until an "
                        f"administrator reviews it and runs 'boot seal'.")
                    continue
            values, problems = parse_config(text, filename)
            self.config_problems += [f"{filename} {p}" for p in problems]
            self.config.update(values)

    def config_rows(self):
        """[(key, effective_value, default, source, value in the file)] for `config list` and Settings > Config."""
        in_files = {}
        for filename in CONFIG_FILES:
            text = self._read_text_or_none(self._config_path(filename))
            in_files[filename] = parse_config(text, filename)[0] if text is not None else {}
        rows = []
        for key in CONFIG_SPEC:
            filename = config_file_of(key)
            in_file = in_files[filename]
            if key in in_file and not self.config_trusted and self.config[key] != in_file[key]:
                source = f"{filename}, not sealed (ignored)"
            elif key in in_file:
                source = filename
            else:
                source = "default"
            rows.append((key, self.config[key], CONFIG_DEFAULTS[key], source, in_file.get(key)))
        return rows

    def set_config_values(self, values):
        """Administrators and root: write settings into config.cf / hosting.cf. Returns (ok, message). The file is
        then CHANGED relative to the Boot Guard seal: nothing uses it until `boot seal` (see _load_config)."""
        if not self.can_administer():
            return False, "permission denied (administrators only)"
        clean = {}
        for key, text in values.items():
            key = str(key).lower()
            if key not in CONFIG_SPEC:
                return False, f"unknown setting '{_clean_text(key, 30)}'"
            ok, parsed = config_value(key, text)
            if not ok:
                return False, f"{key}: {parsed}"
            clean[key] = parsed
        written = []
        for filename in CONFIG_FILES:
            mine = {k: v for k, v in clean.items() if config_file_of(k) == filename}
            if not mine:
                continue
            path = self._config_path(filename)
            text = self._read_text_or_none(path)
            if text is None:
                text = "# TerminalOS settings. See `config list`. Changes need an administrator to run `boot seal`.\n"
            for key, parsed in mine.items():
                text = config_with(text, key, str(parsed).lower() if isinstance(parsed, bool) else parsed)
            try:
                with open(path, "w", encoding="utf-8") as f:      # in place: keeps the file's owner / permissions
                    f.write(text)
            except OSError as e:
                return False, f"could not write {filename}: {e.strerror}"
            written.append(filename)
        self._boot_log("config-changed", ", ".join(f"{k}={'(hidden)' if k in HIDDEN_CONFIG else v}" for k, v in sorted(clean.items())))
        return True, (f"saved to {' and '.join(written)}. {'They are' if len(written) > 1 else 'It is'} part of the sealed boot "
                      f"files, so the change is ignored until an administrator reviews it and runs 'boot seal'.")

    def _cmd_config(self, args):
        """config list | config get <key> | config set <key> <value>   (administrators and root)"""
        if not self.can_administer():
            print("config: permission denied (administrators only)")
            return
        sub = args[0] if args else "list"
        if sub == "list" and len(args) <= 1:
            for key, value, default, source, _ in self.config_rows():
                if key in HIDDEN_CONFIG:
                    print(f"{key:<22} {'(set)' if value else '(empty)':<8} (hidden; shown by: config get {key})")
                    continue
                print(f"{key:<22} {str(value).lower() if isinstance(value, bool) else value!s:<8} "
                      f"(default {str(default).lower() if isinstance(default, bool) else default}; {source})")
            for problem in self.config_problems:
                print(f"note: {problem}")
            if not self.config_trusted:
                print("note: a settings file is not sealed, so the defaults are in force for it. Run 'boot seal' after review.")
            return
        if sub == "get" and len(args) == 2:
            key = args[1].lower()
            if key not in CONFIG_SPEC:
                print(f"config: unknown setting '{_clean_text(key, 30)}'")
                return
            print(self.config[key])
            return
        if sub == "set" and len(args) == 3:
            key = args[1].lower()
            if key not in CONFIG_SPEC:
                print(f"config: unknown setting '{_clean_text(key, 30)}'")
                return
            ok, parsed = config_value(key, args[2])
            if not ok:
                print(f"config: {key}: {parsed}")
                return
            if not self._reauth():
                return
            ok, message = self.set_config_values({key: args[2]})
            print(f"config: {message}")
            return
        print("usage: config list | config get <key> | config set <key> <value>")

    # --------------------------------------------------------- wallpaper folders
    def _ensure_user_dirs(self, name):
        """Every user gets <home>/wallpapers for their own desktop pictures (created with a short README) and
        <home>/Desktop, the folder whose files and folders the desktop shows as icons."""
        try:
            os.makedirs(os.path.join(self._user_home(name), DESKTOP_DIR), exist_ok=True)
        except (OSError, ValueError):
            pass
        try:
            folder = os.path.join(self._user_home(name), WALLPAPER_DIR)
            fresh = not os.path.isdir(folder)
            os.makedirs(folder, exist_ok=True)
            readme = os.path.join(folder, "README.txt")
            if fresh and not os.path.exists(readme):
                with open(readme, "w", encoding="utf-8") as f:
                    f.write("Put your own desktop pictures in this folder (.png .gif .jpg .jpeg .heic .bmp .tiff .webp).\n"
                            "Then open Settings > Appearance in the TerminalOS desktop and pick one.\n")
        except (OSError, ValueError):
            pass

    def _ensure_all_user_dirs(self):
        if self.users:
            self.nas_root()                         # not before anything is installed: an empty ./home stays empty
        for name in list(self.users):
            self._ensure_user_dirs(name)

    # ------------------------------------------------------------ boot guard
    # What this is: a tamper-EVIDENCE layer. At start-up (before any account is trusted) it compares
    # the boot code (main.py, gui.py) and the privilege files (.admins, .root_pw, .passwd) with the
    # fingerprints it recorded the last time the app itself changed them. Edits made behind the app's
    # back are reported, and for .admins / .root_pw the sealed copy is restored.
    # What it is NOT: protection against someone who can rewrite main.py or the seal itself, or against
    # plugins (they run inside this program). Only the operating system can guard its own bootloader:
    # see harden.sh and the threat-model section of SECURITY_REPORT.md.
    @staticmethod
    def _sha256_file(path):
        try:
            with open(path, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        except FileNotFoundError:
            return "absent"
        except OSError:
            return "unreadable"

    @staticmethod
    def _read_text_or_none(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return f.read()
        except OSError:
            return None

    def _code_dir(self):
        return os.path.dirname(os.path.abspath(__file__))

    def _boot_log(self, event, detail=""):
        try:
            with open(self.boot_log_path, "a", encoding="utf-8") as f:
                f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')}\t{event}\t{self._strip_control(detail)}\n")
            os.chmod(self.boot_log_path, 0o600)
        except OSError:
            pass

    def _read_seal(self):
        """Returns the seal dict, None if there is no seal file, or False if it is unreadable."""
        if not os.path.exists(self.seal_path):
            return None
        try:
            import json
            with open(self.seal_path, "r", encoding="utf-8") as f:
                seal = json.load(f)
            if (isinstance(seal, dict) and isinstance(seal.get("code"), dict)
                    and isinstance(seal.get("data"), dict)):
                return seal
        except (OSError, ValueError):
            pass
        return False

    def _write_seal(self, seal):
        import json
        tmp_path = "%s.%d.%d.tmp" % (self.seal_path, os.getpid(), threading.get_ident())     # unique: processes write at the same time
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(seal, f, indent=1, sort_keys=True)
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            os.replace(tmp_path, self.seal_path)
            return True
        except OSError as e:
            print(f"warning: could not write the boot seal: {e.strerror}")
            return False

    def _data_fingerprint(self):
        return {
            "data": {".passwd": self._sha256_file(self.passwd_path),
                     ADMINS_FILE: self._sha256_file(self.admins_path),
                     ROOT_PW_FILE: self._sha256_file(self.root_pw_path)},
            "admins_text": self._read_text_or_none(self.admins_path),
            "root_pw_text": self._read_text_or_none(self.root_pw_path),
        }

    def _code_fingerprint(self):
        base = self._code_dir()
        return {name: self._sha256_file(os.path.join(base, name)) for name in BOOT_CODE_FILES}

    def _seal_all(self, reason):
        """Trust the files as they are NOW (first start, or an admin ran `boot seal` after review)."""
        if self._guard_blocked:
            return False
        seal = {"version": 1, "sealed_at": time.strftime("%Y-%m-%d %H:%M:%S"), "reason": reason,
                "code": self._code_fingerprint()}
        seal.update(self._data_fingerprint())
        ok = self._write_seal(seal)
        if ok:
            self._boot_log("sealed", reason)
        return ok

    def _seal_data(self):
        """The app itself just changed a privilege file: record it. The CODE fingerprints are never
        touched here, so changed boot code stays flagged until someone re-seals on purpose."""
        if self._guard_blocked:
            return
        with self._lock:
            seal = self._read_seal()
            if not isinstance(seal, dict):
                return
            seal.update(self._data_fingerprint())
            self._write_seal(seal)

    def _boot_guard_check(self):
        """Runs before .admins / .root_pw are loaded."""
        unreadable = [os.path.basename(pth) for pth in (self.passwd_path, self.admins_path, self.root_pw_path, self.seal_path)
                      if os.path.lexists(pth) and not os.access(pth, os.R_OK)]
        if unreadable:
            # Run by a different user than the one that owns home/ (for example started as `claude` after an install as
            # root). Treating those files as missing would "restore" them to nothing and write a wrong seal, so do
            # NOTHING to the seal or the privilege files until the right user runs this.
            self._guard_blocked = True
            self.boot_alerts.append("Cannot read %s: this program is running as a different user than the one that owns "
                                    "home/. Boot Guard is paused and nothing was changed." % ", ".join(unreadable))
            return
        seal = self._read_seal()
        have_data = any(os.path.exists(pth) for pth in (self.passwd_path, self.admins_path))
        if seal is None:
            if have_data:
                self.boot_alerts.append(
                    "Boot Guard had no seal (first start after the upgrade, or the seal was deleted). "
                    "A new seal was created from the current files.")
            return
        if seal is False:
            self.boot_alerts.append("The boot seal was unreadable. A new seal was created from the current files.")
            self._boot_log("seal-unreadable", "re-created")
            try:
                os.remove(self.seal_path)
            except OSError:
                pass
            return
        # privilege files: restore the sealed copy if they were edited outside the app
        restore = ((ADMINS_FILE, self.admins_path, "admins_text"),
                   (ROOT_PW_FILE, self.root_pw_path, "root_pw_text"))
        for name, path, key in restore:
            if self._sha256_file(path) != seal["data"].get(name, "absent"):
                sealed_text = seal.get(key)
                try:
                    if sealed_text is None:
                        if os.path.exists(path):
                            os.remove(path)
                    else:
                        with open(path, "w", encoding="utf-8") as f:
                            f.write(sealed_text)
                        os.chmod(path, 0o600)
                    self.boot_alerts.append(f"{name} was changed outside TerminalOS; the sealed version was restored.")
                    self._boot_log("restored", name)
                except OSError as e:
                    self.boot_alerts.append(f"{name} was changed outside TerminalOS and could not be restored: {e.strerror}")
        if self._sha256_file(self.passwd_path) != seal["data"].get(".passwd", "absent"):
            self.boot_alerts.append(".passwd was changed outside TerminalOS (accepted as is; check the accounts).")
            self._boot_log("passwd-changed", "accepted")
        # boot code: report only (a change here is evidence, not something we can undo)
        current = self._code_fingerprint()
        for name in BOOT_CODE_FILES:
            was, now = seal["code"].get(name, "absent"), current[name]
            if was != now:
                what = "was added" if was == "absent" else "was removed" if now == "absent" else "changed"
                self.boot_alerts.append(
                    f"{name} {what} since it was sealed. If you did not do this, do not trust this "
                    f"installation. (Administrators: review it, then run 'boot seal'.)")
                self._boot_log("code-changed", f"{name} {was[:12]} -> {now[:12]}")

    def _boot_guard_finish(self):
        if self._guard_blocked:
            return
        seal = self._read_seal()
        if not isinstance(seal, dict):
            self._seal_all("first start" if not self.boot_alerts else "re-created at start-up")
        else:
            self._seal_data()             # accept the (checked) privilege files as the new baseline
        for alert in self.boot_alerts:
            self._boot_log("alert", alert)

    def boot_status(self):
        """Live comparison of the files with the seal: [(name, 'OK'|'CHANGED'|...)], sealed_at."""
        seal = self._read_seal()
        if not isinstance(seal, dict):
            return [], None
        rows = []
        current = self._code_fingerprint()
        for name in BOOT_CODE_FILES:
            was, now = seal["code"].get(name, "absent"), current[name]
            rows.append((name, "OK" if was == now else "CHANGED" if "absent" not in (was, now)
                         else "ADDED" if was == "absent" else "REMOVED"))
        cur = self._data_fingerprint()["data"]
        for name in (".passwd", ADMINS_FILE, ROOT_PW_FILE):
            rows.append((name, "OK" if cur[name] == seal["data"].get(name, "absent") else "CHANGED"))
        return rows, seal.get("sealed_at")

    def boot_seal(self, who):
        ok = self._seal_all(f"re-sealed by {who}")
        if ok:
            self.boot_alerts.clear()
            self._load_config()               # the sealed config.cf is trusted from now on
        return ok

    def _cmd_boot(self, args):
        """boot status | boot log | boot seal   (administrators and root)"""
        if not self.can_administer():
            print("boot: permission denied (administrators only)")
            return
        sub = args[0] if args else "status"
        if sub == "status":
            rows, sealed_at = self.boot_status()
            print("=== BOOT GUARD ===")
            print(f"sealed:  {sealed_at or 'not sealed'}")
            for name, state in rows:
                print(f"  {name:<12} {state}")
            if self.boot_alerts:
                print("warnings at start-up:")
                for a in self.boot_alerts:
                    print(f"  ! {a}")
            print("note: this detects edits made outside TerminalOS; it cannot stop someone who can "
                  "rewrite main.py or the seal. See SECURITY_REPORT.md.")
            return
        if sub == "log":
            try:
                with open(self.boot_log_path, "r", encoding="utf-8") as f:
                    lines = f.read().splitlines()[-30:]
            except OSError:
                lines = []
            print("\n".join(lines) if lines else "(the boot log is empty)")
            return
        if sub == "seal" and len(args) == 1:
            if not self._reauth():
                return
            if self.boot_seal(self.current_user):
                print("boot: the current boot code and privilege files are now the trusted baseline.")
            return
        print("usage: boot status | boot log | boot seal")

    # ---------------------------------------------------------------- admins
    def is_admin(self, name):
        return name in self.admins

    def default_admin(self):
        return self.admins[0] if self.admins else None

    def can_administer(self):
        """The logged-in user is root or an administrator."""
        return self._is_root() or self.is_admin(self.current_user)

    def _load_admins(self):
        """Admins live in ./home/.admins (first line = default admin). If the file does not
        exist yet (accounts made before admins were introduced) the FIRST account in
        .passwd, i.e. the first one ever created, becomes the default admin."""
        admins, raw, readable = [], [], True
        if os.path.exists(self.admins_path):
            try:
                with open(self.admins_path, "r", encoding="utf-8") as f:
                    for line in f:
                        n = line.strip()
                        if n:
                            raw.append(n)
                        if n in self.users and n not in admins:
                            admins.append(n)
            except OSError:
                readable = False
        if not admins and self.users:
            admins = [next(iter(self.users))]
        self.admins = admins
        # write only to REPAIR the file (missing, or it names accounts that do not exist / lists nobody): a process that merely
        # starts must not rewrite it (it could undo a change another process made a moment ago)
        if readable and not self.remote and self.users and (not os.path.exists(self.admins_path) or raw != admins):
            self._save_admins()

    def _save_admins(self):
        tmp_path = "%s.%d.%d.tmp" % (self.admins_path, os.getpid(), threading.get_ident())
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                for name in self.admins:
                    f.write(name + "\n")
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            os.replace(tmp_path, self.admins_path)
        except OSError as e:
            print(f"warning: could not save admin list: {e.strerror}")
            return
        self._seal_data()

    def grant_admin(self, name):
        """Returns (ok, message). Callers must already have checked the caller's rights."""
        try:
            with self._accounts_txn():
                if not self._valid_username(name) or name not in self.users:
                    return False, f"No such user '{name}'."
                if name in self.admins:
                    return False, f"'{name}' is already an administrator."
                self.admins.append(name)
                self._save_admins()
                return True, f"'{name}' is now an administrator."
        except OSError as e:
            return False, f"could not read the account files: {e.strerror}"

    def revoke_admin(self, name):
        try:
            with self._accounts_txn():
                if name not in self.admins:
                    return False, f"'{name}' is not an administrator."
                if name == self.default_admin():
                    return False, (f"'{name}' is the default administrator (the first account created) "
                                   f"and always stays an administrator.")
                self.admins.remove(name)
                self._save_admins()
                return True, f"'{name}' is no longer an administrator."
        except OSError as e:
            return False, f"could not read the account files: {e.strerror}"

    def _forget_admin(self, name):
        """An account was deleted: drop it from the admin list; keep at least one admin."""
        try:
            with self._accounts_txn():
                if name in self.admins:
                    self.admins.remove(name)
                if not self.admins and self.users:
                    self.admins = [next(iter(self.users))]
                self._save_admins()
        except OSError:
            pass

    # --------------------------------------------------------- root password
    def root_password_is_custom(self):
        return os.path.exists(self.root_pw_path)

    def _root_password_ok(self, pw):
        """True if pw is the root password: the custom one if an admin set it, else the built-in."""
        if self.root_password_is_custom():
            try:
                with open(self.root_pw_path, "r", encoding="utf-8") as f:
                    stored = f.read().strip()
            except OSError:
                return False
            ok, _ = self._verify_hash(stored, pw)
            return ok
        real_pw = base64.b64decode(self.__root_pw_b64).decode()
        return hmac.compare_digest(pw, real_pw)

    def set_root_password(self, pw):
        if not pw:
            return False, "The root password cannot be empty."
        with self._lock:
            tmp_path = self.root_pw_path + ".tmp"
            try:
                with open(tmp_path, "w", encoding="utf-8") as f:
                    f.write(self._make_hash(pw) + "\n")
                try:
                    os.chmod(tmp_path, 0o600)
                except OSError:
                    pass
                os.replace(tmp_path, self.root_pw_path)
            except OSError as e:
                return False, f"Could not save the root password: {e.strerror}"
            self._seal_data()
        return True, "Root password changed."

    def reset_root_password(self):
        with self._lock:
            try:
                os.remove(self.root_pw_path)
            except FileNotFoundError:
                return False, "The root password is already the built-in default."
            except OSError as e:
                return False, f"Could not reset: {e.strerror}"
            self._seal_data()
        return True, "Root password reset to the built-in default."

    # ---- the logged-in user. `sudo` lets ONE thread (the one running the command) see root for a moment: a plugin app
    # or temporary shell running at the same time on another thread keeps its own rights.
    @property
    def current_user(self):
        override = getattr(self.__dict__.get("_ctx"), "sudo", None)
        return override or self.__dict__.get("_current_user")

    @current_user.setter
    def current_user(self, value):
        self._current_user = value

    SUDO_DENIED = frozenset({"sudo", "login", "logout", "exit", "root", "gui", "edit", "sandbox", "factory"})

    def _cmd_sudo(self, args):
        """sudo <command ...>: run ONE command as root, one time. Administrators only; asks for YOUR password.
        Afterwards you are yourself again (nothing stays elevated, other threads never see root)."""
        user = self.current_user
        if user is None:
            print("sudo: you must be logged in.")
            return
        if not args:
            print("usage: sudo <command ...>     run one command as root (administrators)")
            return
        word = args[0].lower()
        if self._is_root():
            if word in self.SUDO_DENIED:
                print(f"sudo: '{word}' cannot be run with sudo.")
                return
            self.execute_command(shlex.join(args))        # already root: nothing to elevate
            return
        if not self.is_admin(user):
            self._boot_log("sudo-denied", f"{user} is not an administrator")
            print(f"sudo: {user} is not an administrator (permission denied).")
            return
        if word in self.SUDO_DENIED:
            print(f"sudo: '{word}' cannot be run with sudo.")
            return
        if not self._reauth(f"[sudo] password for {user}: "):
            self._boot_log("sudo-failed", f"{user}: wrong password")
            return
        self._boot_log("sudo", f"{user} ran '{word}' as root")      # the command NAME only: arguments may hold secrets
        self._ctx.sudo = "root"
        try:
            self.execute_command(shlex.join(args))
        finally:
            self._ctx.sudo = None

    def _become_root(self):
        self.current_user = "root"
        self.hostname = "computer1"
        self.cwd = self.home_root
        self._ensure_user_dirs("root")
        self._ensure_user_venv_background("root")

    def _reauth(self, prompt="Your password: "):
        """Sensitive admin actions ask for the caller's own password again (root needs none), and, when the account
        switched on an authenticator (`totp`), for its 6-digit code too.
        A script cannot answer this prompt on its own: it goes to the person at the keyboard."""
        if self._is_root():
            return True
        pw = input(prompt)
        ok, message = self.verify_password(self.current_user, pw)
        if not ok:
            print(message or "Authentication failed.")
            return False
        if self.totp_enabled(self.current_user):
            code = input("Authenticator code: ")
            ok, message = self.totp_check(self.current_user, code)
            if not ok:
                print(message)
        return ok

    # ---- authenticator codes (TOTP, RFC 6238) for administrators: asked after the password at every re-authentication
    # (sudo, root, update install, host approve ...). The secret lives in ./home/.totp/<user> (0600), outside every user's
    # folder; a code works once. Five wrong codes lock that account's codes for five minutes.
    TOTP_STEP = 30

    def _totp_path(self, user):
        return os.path.join(self.home_root, TOTP_DIR, user)

    def totp_enabled(self, user):
        return bool(user) and self._valid_username(user) and os.path.isfile(self._totp_path(user))

    @staticmethod
    def totp_code(secret_b32, counter):
        key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
        digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
        offset = digest[-1] & 15
        return "%06d" % ((struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000)

    def totp_check(self, user, code, now=None):
        """(ok, message). Accepts the current code and the neighbours (clock drift); a code is accepted once."""
        fails = self.__dict__.setdefault("_totp_fails", {})
        count, until = fails.get(user, (0, 0))
        now = time.time() if now is None else now
        if until > now:
            return False, "Too many wrong codes. Try again in a few minutes."
        try:
            with open(self._totp_path(user), "r", encoding="ascii") as f:
                lines = f.read().split()
            secret, last = lines[0], int(lines[1]) if len(lines) > 1 else 0
        except (OSError, ValueError, IndexError):
            return False, "Authentication failed."
        code = str(code).strip().replace(" ", "")
        step = int(now // self.TOTP_STEP)
        for counter in (step, step - 1, step + 1):
            if counter > last and re.fullmatch(r"[0-9]{6}", code) and hmac.compare_digest(self.totp_code(secret, counter), code):
                try:
                    with open(self._totp_path(user), "w", encoding="ascii") as f:
                        f.write("%s\n%d\n" % (secret, counter))
                    os.chmod(self._totp_path(user), 0o600)
                except OSError:
                    pass
                fails.pop(user, None)
                return True, ""
        count += 1
        fails[user] = (count, now + 300 if count >= 5 else 0)
        return False, "Authentication failed."

    def _cmd_totp(self, args):
        """totp status | totp setup | totp off | totp reset <user>   (administrators, at the keyboard)"""
        if self.remote or not self.can_administer() or self._is_root():
            print("totp: administrators only (log in as the administrator, not as root)")
            return
        if self._automated_depth() > 0:
            print("totp: scripts, plugins and apps cannot change authenticator settings")
            return
        sub = args[0] if args else "status"
        me = self.current_user
        if sub == "status":
            print("authenticator codes are %s for %s" % ("ON" if self.totp_enabled(me) else "off", me))
            return
        if sub == "setup" and len(args) == 1:
            if self.totp_enabled(me):
                print("totp: already on. Switch it off first with: totp off")
                return
            if not self._reauth("Your password: "):
                return
            secret = base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")
            print("Add this to your authenticator app (Google Authenticator, Authy, 1Password ...):")
            print("  key:  " + " ".join(secret[i:i + 4] for i in range(0, len(secret), 4)))
            print("  link: otpauth://totp/TerminalOS:%s?secret=%s&issuer=TerminalOS" % (me, secret))
            code = input("Type the 6-digit code it shows to switch codes on: ")
            step = int(time.time() // self.TOTP_STEP)
            if not any(hmac.compare_digest(self.totp_code(secret, c), code.strip().replace(" ", "")) for c in (step, step - 1, step + 1)):
                print("totp: that code is wrong; nothing was changed.")
                return
            os.makedirs(os.path.join(self.home_root, TOTP_DIR), mode=0o700, exist_ok=True)
            with open(self._totp_path(me), "w", encoding="ascii") as f:
                f.write("%s\n%d\n" % (secret, step))
            os.chmod(self._totp_path(me), 0o600)
            self._boot_log("totp-on", me)
            print("Authenticator codes are ON. Keep the key safe: it is asked after your password for sudo, root, update install, host approve and similar.")
            return
        if sub == "off" and len(args) == 1:
            if not self.totp_enabled(me):
                print("totp: it is not on.")
                return
            if not self._reauth("Your password: "):
                return
            os.unlink(self._totp_path(me))
            self._boot_log("totp-off", me)
            print("Authenticator codes are off.")
            return
        if sub == "reset" and len(args) == 2:
            target = args[1]
            if target == me or not self._valid_username(target) or target not in self.users or not self.totp_enabled(target):
                print("totp: that account has no authenticator, or it is your own (use: totp off)")
                return
            if not self._reauth("Your password: "):
                return
            os.unlink(self._totp_path(target))
            self._boot_log("totp-reset", f"{me} reset {target}")
            print(f"Authenticator codes of {target} are off.")
            return
        print("usage: totp status | totp setup | totp off | totp reset <user>")

    def _is_root(self):
        return self.current_user == "root"

    def _user_home(self, username):
        if not self._valid_username(username):
            raise ValueError(f"invalid username: {username!r}")
        home = os.path.abspath(os.path.join(self.home_root, username))
        if os.path.dirname(home) != self.home_root:
            raise ValueError(f"invalid username: {username!r}")
        return home

    # ---- plugin command lifecycle
    def _make_register_command(self, label, registered_names, source=None):
        """Returns the register_command() given to plugins. Built-in commands
        can never be replaced; every plugin-made command is tracked (with the
        plugin file it came from, so the user can switch it off in Settings)
        and removed when the user changes."""
        def register_command(name, handler, help_text=None):
            if (not isinstance(name, str) or not name
                    or not name.isascii() or not name.isalnum()):
                print(f"{label}: rejected command name '{name}' "
                      f"(must be a non-empty alphanumeric string)")
                return
            key = name.lower()
            if key in self._builtin_commands:
                print(f"{label}: rejected command name '{name}' "
                      f"(built-in command, cannot be replaced)")
                return

            def wrapped(args_inner):
                handler(args_inner)

            self._register_plugin_command(source, key, wrapped, None if help_text is None else str(help_text))
            registered_names.append(key)
        return register_command

    # ---- which plugin commands / apps a user wants (Settings > Commands, the `commands` command)
    def _prefs_path(self, username):
        return os.path.join(self._user_home(username), COMMAND_PREFS_FILE)

    def load_command_prefs(self, username):
        """Read (and validate) the user's choices; a missing or damaged file means 'everything on'."""
        prefs = {"off_plugins": [], "off_commands": {}, "off_apps": [], "unsandboxed": False}
        try:
            with open(self._prefs_path(username), "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                name_ok = lambda v: isinstance(v, str) and 0 < len(v) <= 80 and "\x00" not in v
                as_list = lambda v: v if isinstance(v, list) else []
                prefs["unsandboxed"] = data.get("unsandboxed") is True
                prefs["off_plugins"] = [v for v in as_list(data.get("off_plugins")) if name_ok(v)][:200]
                prefs["off_apps"] = [v for v in as_list(data.get("off_apps")) if name_ok(v)][:200]
                offc = data.get("off_commands", {})
                if isinstance(offc, dict):
                    for src, names in list(offc.items())[:200]:
                        if name_ok(src) and isinstance(names, list):
                            kept = [v for v in names if name_ok(v)][:500]
                            if kept:
                                prefs["off_commands"][src] = kept
        except (OSError, ValueError):
            pass
        self._cmd_prefs, self._prefs_user = prefs, username
        return prefs

    def _save_command_prefs(self):
        if self._cmd_prefs is None or not self._prefs_user:
            return False
        path = self._prefs_path(self._prefs_user)
        tmp = path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self._cmd_prefs, f, indent=1)
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, path)
            return True
        except OSError:
            return False

    def command_enabled(self, source, key):
        prefs = self._cmd_prefs
        if not prefs:
            return True
        return source not in prefs["off_plugins"] and key not in prefs["off_commands"].get(source, ())

    def app_enabled(self, name):
        if not self._cmd_prefs:
            return True
        spec = self.gui_apps.get(name) or {}
        return name not in self._cmd_prefs["off_apps"] and spec.get("source") not in self._cmd_prefs["off_plugins"]

    def _register_plugin_command(self, source, key, wrapped, help_text):
        source = source or "(unnamed plugin)"
        self._plugin_pool[(source, key)] = (wrapped, help_text)
        self._plugin_order = [x for x in self._plugin_order if x != (source, key)] + [(source, key)]
        self.plugin_commands.add(key)
        self._apply_plugin_command(key)

    def _apply_plugin_command(self, key):
        """Make `key` point at the last ENABLED plugin command of that name (or remove it)."""
        chosen = None
        for src, k in self._plugin_order:
            if k == key and self.command_enabled(src, k):
                chosen = (src, k)
        if chosen is None:
            self.commands.pop(key, None)
            self.command_help.pop(key, None)
            return
        handler, help_text = self._plugin_pool[chosen]
        self.commands[key] = handler
        if help_text is not None:
            self.command_help[key] = help_text
        else:
            self.command_help.pop(key, None)

    def plugin_command_table(self):
        """Rows for Settings and `commands list`: one per plugin command / app of the plugins loaded now."""
        rows = []
        for (src, key) in sorted(self._plugin_pool, key=lambda x: (x[0].lower(), x[1])):
            rows.append({"kind": "command", "source": src, "name": key, "trust": self._plugin_trust.get(src, "trusted"),
                         "help": self._plugin_pool[(src, key)][1] or "",
                         "enabled": self.command_enabled(src, key),
                         "active": self.commands.get(key) is self._plugin_pool[(src, key)][0]})
        for name in sorted(self.gui_apps, key=str.lower):
            rows.append({"kind": "app", "source": self.gui_apps[name].get("source") or "(unnamed plugin)", "name": name,
                         "trust": self._plugin_trust.get(self.gui_apps[name].get("source"), "trusted"),
                         "help": "", "enabled": self.app_enabled(name), "active": self.app_enabled(name)})
        return rows

    def set_command_enabled(self, source, name, enabled):
        """Switch one plugin command (or app) on / off for the logged-in user. Returns True if something changed."""
        if self._cmd_prefs is None or not self._prefs_user or self.current_user is None:
            return False
        with self._lock:
            if (source, name) in self._plugin_pool:
                off = self._cmd_prefs["off_commands"].setdefault(source, [])
                if enabled and name in off:
                    off.remove(name)
                elif not enabled and name not in off:
                    off.append(name)
                if not off:
                    self._cmd_prefs["off_commands"].pop(source, None)
                self._apply_plugin_command(name)
            elif name in self.gui_apps:
                off = self._cmd_prefs["off_apps"]
                if enabled and name in off:
                    off.remove(name)
                elif not enabled and name not in off:
                    off.append(name)
                if self.on_apps_changed is not None:
                    self.on_apps_changed()
            else:
                return False
            return self._save_command_prefs()

    def set_plugin_enabled(self, source, enabled):
        """Switch every command of one plugin file on / off at once."""
        if self._cmd_prefs is None or not self._prefs_user or self.current_user is None:
            return False
        with self._lock:
            off = self._cmd_prefs["off_plugins"]
            if enabled:
                if source in off:
                    off.remove(source)
                self._cmd_prefs["off_commands"].pop(source, None)       # "on" means all of its commands
                for name, spec in self.gui_apps.items():
                    if spec.get("source") == source and name in self._cmd_prefs["off_apps"]:
                        self._cmd_prefs["off_apps"].remove(name)
            elif source not in off:
                off.append(source)
            for (src, key) in list(self._plugin_pool):
                if src == source:
                    self._apply_plugin_command(key)
            if self.on_apps_changed is not None:
                self.on_apps_changed()
            return self._save_command_prefs()

    def reset_command_prefs(self):
        if self._cmd_prefs is None:
            return False
        with self._lock:
            self._cmd_prefs.update({"off_plugins": [], "off_commands": {}, "off_apps": []})
            for key in {k for _, k in self._plugin_pool}:
                self._apply_plugin_command(key)
            if self.on_apps_changed is not None:
                self.on_apps_changed()
            return self._save_command_prefs()

    def _cmd_commands(self, args):
        """commands list | enable|disable <plugin.py> [command] | reset"""
        action = args[0].lower() if args else "list"
        if self.current_user is None or self._cmd_prefs is None:
            print("commands: log in first.")
            return
        if action == "list":
            rows = self.plugin_command_table()
            if not rows:
                print("No plugin commands are loaded. Load one with: pm flash <plugin.py>")
                return
            last = None
            for r in rows:
                if r["source"] != last:
                    last = r["source"]
                    print(("[off] " if last in self._cmd_prefs["off_plugins"] else "") + last
                          + ("   (sandboxed: read-only, no programs, no network)" if r.get("trust") == "sandbox" else ""))
                mark = "on " if r["enabled"] else "off"
                what = "(app) " if r["kind"] == "app" else ""
                print(f"  [{mark}] {r['name']:<14} {what}{r['help'][:60]}")
            print("Switch with: commands enable|disable <plugin.py> [command]   (reset: commands reset)")
        elif action in ("enable", "disable") and len(args) in (2, 3):
            on = action == "enable"
            if len(args) == 2:
                if not any(src == args[1] for src, _ in self._plugin_pool) and not any(
                        (a.get("source") == args[1]) for a in self.gui_apps.values()):
                    print(f"commands: no loaded plugin named '{args[1]}'.")
                    return
                ok = self.set_plugin_enabled(args[1], on)
            else:
                name = args[2] if (args[1], args[2]) in self._plugin_pool else args[2].lower()
                ok = self.set_command_enabled(args[1], name, on)
                if not ok and not ((args[1], name) in self._plugin_pool or name in self.gui_apps):
                    print(f"commands: '{args[1]}' has no loaded command or app '{args[2]}'.")
                    return
            print("Done." if ok else "commands: could not save your choice.")
        elif action == "reset" and len(args) == 1:
            print("All plugin commands are on again." if self.reset_command_prefs() else "commands: could not save.")
        elif action == "sandbox" and len(args) in (1, 2):
            self._cmd_sandbox_switch(args[1].lower() if len(args) == 2 else "status")
        elif action == "perms" and (len(args) == 1 or (len(args) == 3 and args[1] == "revoke")):
            if len(args) == 3:
                if self._automated_depth() > 0:
                    print("commands: scripts, plugins and apps cannot revoke permissions")
                elif self.revoke_plugin_permissions(args[2]):
                    print("Revoked and stopped. It asks again the next time you load it.")
                else:
                    print("commands: you have not answered for '%s'" % _clean_text(args[2], 40))
            else:
                data = self._load_plugin_perms()
                if not data:
                    print("You have not answered any plugin's permission questions yet (plugins that declare permissions ask before their first run).")
                for name, e in sorted(data.items()):
                    print(f"{name:<28} allowed: {', '.join(e['granted']) or 'nothing'}   asked: {', '.join(e['declared']) or '-'}")
        else:
            print("usage: commands list | enable|disable <plugin.py> [command] | reset | sandbox [on|off] | perms [revoke <plugin.py>]")

    # ---- permissions of sandboxed plugins. A plugin DECLARES what it wants in a header comment
    #       # terminalos-permissions: own-data, terminal-read
    # The person answers Allow / Deny once per version of the file (SHA-256); the answer is kept in
    # home/<user>/.plugin_perms.json and `commands perms revoke <plugin>` takes it back. The declaration proves nothing about
    # what the code does: the SANDBOX enforces every grant (own-data goes through the parent process, which re-checks it on
    # every call; nothing is writable by the worker itself). Visitors can only be granted what the sandbox enforces.
    PERM_RE = re.compile(r"^#\s*terminalos-permissions:\s*(.{1,200})$", re.M)
    PERMISSIONS = {
        "apps": "show its own app window (drawn by TerminalOS from simple widgets the plugin describes; it still cannot touch anything outside the sandbox)",
        "own-data": "keep small data files in its own data folder (plugins/<name>); it can touch nothing else",
        "terminal-read": "run read-only commands such as ls and cat (every sandboxed plugin may; listed for clarity)",
        "outside-sandbox": "run OUTSIDE the sandbox with your full rights (only a local administrator can allow this, never a visitor)",
    }

    def _plugin_perms_path(self):
        return os.path.join(self._user_home(self.current_user), ".plugin_perms.json")

    def _load_plugin_perms(self):
        try:
            with open(self._plugin_perms_path(), "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError, TypeError):
            return {}
        out = {}
        if isinstance(data, dict):
            for name, e in data.items():
                if isinstance(name, str) and isinstance(e, dict) and isinstance(e.get("sha256"), str) and isinstance(e.get("granted"), list):
                    out[name[:80]] = {"sha256": e["sha256"][:64], "declared": [str(p)[:30] for p in e.get("declared", [])][:8],
                                      "granted": [p for p in e["granted"] if p in self.PERMISSIONS][:8], "by_admin": bool(e.get("by_admin"))}
        return out

    def _save_plugin_perms(self, data):
        try:
            tmp = self._plugin_perms_path() + ".tmp%d" % os.getpid()
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(tmp, self._plugin_perms_path())
            return True
        except (OSError, ValueError):
            return False

    def declared_permissions(self, plugin_code):
        text = plugin_code.decode("utf-8", "replace") if isinstance(plugin_code, bytes) else str(plugin_code)
        m = self.PERM_RE.search("\n".join(text.splitlines()[:40]))
        names = []
        for p in re.split(r"[,\s]+", m.group(1).strip()) if m else []:
            p = re.sub(r"[^A-Za-z0-9_.-]", "", p)[:30].lower()
            if p and p not in names:
                names.append(p)
        return names[:12]

    def can_grant_outside_sandbox(self):
        """Leaving the sandbox is for a LOCAL administrator only: never a visitor, never a standard account."""
        return (not self.remote) and self.current_user is not None and self.is_admin(self.current_user)

    def _ask_permission(self, title, lines, prompt):
        """Allow / Deny, in a dialog when the front end has one (Tk desktop, browser page), else a text question."""
        hook = getattr(self, "on_permission_prompt", None)
        if hook is not None:
            try:
                answer = hook(title, lines)
            except Exception:
                answer = None
            if answer is not None:
                return bool(answer)
        for line in [title] + lines:
            print(line)
        try:
            if self.remote:
                return input(prompt + " [y/N] ").strip().lower() in ("y", "yes")
            return self._plugin_manager._ask_human_confirmation(prompt + " (y/n): ")
        except EOFError:
            return False

    def plugin_permissions(self, source_name, plugin_code):
        """The set of permissions this plugin may use now, or None when it must NOT start. Plugins that declare nothing
        get the baseline only (read-only commands). The stored answer is bound to the file's SHA-256."""
        declared = self.declared_permissions(plugin_code)
        if not declared:
            return frozenset()
        raw = plugin_code if isinstance(plugin_code, bytes) else str(plugin_code).encode("utf-8", "replace")
        digest = hashlib.sha256(raw).hexdigest()
        data = self._load_plugin_perms()
        rec = data.get(source_name)
        if rec and rec["sha256"] == digest:
            granted = set(rec["granted"])
            if "outside-sandbox" in granted and not (rec["by_admin"] and self.can_grant_outside_sandbox()):
                granted.discard("outside-sandbox")
            return frozenset(granted)
        if not getattr(self, "_perm_interactive", True) or self._automated_depth() > 0:
            print(f"pm flash: '{_clean_text(source_name, 40)}' asks for permissions and needs your answer: load it yourself with  pm flash {source_name}")
            return None
        known = [p for p in declared if p in self.PERMISSIONS]
        unknown = [p for p in declared if p not in self.PERMISSIONS]
        lines = []
        for p in known:
            note = ""
            if p == "outside-sandbox" and not self.can_grant_outside_sandbox():
                note = "   [NOT possible for your account]"
            lines.append(f"  - {p}: {self.PERMISSIONS[p]}{note}")
        for p in unknown:
            lines.append(f"  - {_clean_text(p, 30)}: not a permission this system knows (ignored)")
        lines.append("It runs in the plugin sandbox either way. What it asks for is only a wish: the sandbox decides what it can do.")
        if not self._ask_permission(f"'{_clean_text(source_name, 40)}' asks for these permissions:", lines, "Allow them?"):
            print("pm flash: denied; the plugin was NOT loaded.")
            return None
        granted = {p for p in known if p != "outside-sandbox"}
        by_admin = False
        if "outside-sandbox" in known and self.can_grant_outside_sandbox():
            print("This plugin asks to run OUTSIDE the sandbox: with your full rights it could read, change and delete all your files.")
            print("Only allow this for a plugin you wrote or fully trust. Waiting 5 seconds ...")
            time.sleep(5)
            try:
                typed = input("Type OUTSIDE to allow it (anything else keeps it in the sandbox): ")
            except EOFError:
                typed = ""
            if typed.strip() == "OUTSIDE":
                granted.add("outside-sandbox")
                by_admin = True
            else:
                print("It stays in the sandbox.")
        data[source_name] = {"sha256": digest, "declared": declared[:8], "granted": sorted(granted), "by_admin": by_admin}
        self._save_plugin_perms(data)
        return frozenset(granted)

    def revoke_plugin_permissions(self, source_name):
        """Take a stored answer back and stop the plugin's sandbox. Returns True when there was one."""
        if self._automated_depth() > 0:
            return False
        data = self._load_plugin_perms()
        if source_name not in data:
            return False
        del data[source_name]
        ok = self._save_plugin_perms(data)
        sp = self._sandboxes.pop(source_name, None)
        if sp is not None:
            sp.close()
            self._drop_apps_of(source_name)
        return ok

    def _drop_apps_of(self, source_name):
        """Remove the app entries a (sandboxed) plugin registered; the front end is told."""
        gone = [n for n, spec in self.gui_apps.items() if spec.get("source") == source_name]
        for n in gone:
            self.gui_apps.pop(n, None)
        if gone and self.on_apps_changed is not None:
            try:
                self.on_apps_changed()
            except Exception:
                pass

    def perms_trusted(self, name, digest):
        """plugin_mode helper: a plugin the person (a local administrator) allowed to leave the sandbox, for exactly these bytes."""
        try:
            rec = self._load_plugin_perms().get(name)
        except (ValueError, TypeError):
            return False
        return bool(rec and rec["sha256"] == digest and "outside-sandbox" in rec["granted"] and rec["by_admin"] and self.can_grant_outside_sandbox())

    SANDBOX_WARNING = ("Without the plugin sandbox every plugin you load runs INSIDE TerminalOS with your full rights: it can read, change\n"
                       "and delete all your files and anything else this program can reach. Only do this for plugins you wrote or trust.")

    def _cmd_sandbox_switch(self, state):
        """commands sandbox [on|off]: whether plugins nobody approved run in the sandbox for YOU."""
        host_on = bool(self.config["plugin_sandbox"])
        mine = not (self._cmd_prefs or {}).get("unsandboxed")
        if state == "status":
            print(f"Plugin sandbox: {'ON' if self.plugin_sandbox_on() else 'OFF'}"
                  f"   (host setting plugin_sandbox = {'true' if host_on else 'false'}, your own switch = {'on' if mine else 'off'})")
            print("Approved plugins (host approve) always run unsandboxed; every other plugin runs in the sandbox while it is ON.")
        elif state == "on":
            print("Plugin sandbox is ON for you again." if self.set_user_sandbox(True) else "commands: could not save.")
            if not host_on:
                print("(the host setting plugin_sandbox is false, so it is still off for everybody)")
        elif state == "off":
            if self.remote:
                print("commands: the sandbox cannot be switched off in a remote session.")
                return
            if self._automated_depth() > 0:
                print("commands: scripts, plugins and apps cannot switch the sandbox off")
                return
            if not host_on:
                print("The sandbox is already off for everybody (plugin_sandbox = false in config.cf).")
                return
            print(self.SANDBOX_WARNING)
            for left in range(5, 0, -1):
                print(f"  you can continue in {left} s ...", end="\r", flush=True)
                time.sleep(1)
            print(" " * 40, end="\r")
            if input("Type OFF to switch the sandbox off for your account: ").strip() != "OFF":
                print("commands: cancelled, the sandbox stays on.")
                return
            print("Plugin sandbox is OFF for you." if self.set_user_sandbox(False) else "commands: could not save.")
        else:
            print("usage: commands sandbox [on|off]")

    def _make_register_app(self, label, registered_apps, source=None):
        """Returns the register_app() given to plugins: add a GUI app to the desktop Dock.

            register_app(name, builder, icon=None, color=None, size=None)

        builder(win) runs on the GUI thread each time the app is opened and fills win.frame.
        Reserved app names cannot be used; apps disappear when the user logs out."""
        noted = []

        if self.remote and not self.web_apps:     # a text (telnet) visitor has no desktop; a browser visitor has (webtk.py)
            return lambda *a, **k: False

        def register_app(name, builder, icon=None, color=None, size=None):
            if not isinstance(name, str) or not APP_NAME_RE.match(name.strip()):
                print(f"{label}: rejected app name {name!r} (1-20 letters, digits, spaces, - or _)")
                return False
            name = name.strip()
            if name.lower() in BUILTIN_APP_NAMES:
                print(f"{label}: rejected app name '{name}' (built-in app, cannot be replaced)")
                return False
            if any(name.lower() == other.lower() and name != other for other in self.gui_apps):
                print(f"{label}: rejected app name '{name}' (differs only by case from another app)")
                return False
            if not callable(builder):
                print(f"{label}: rejected app '{name}' (the builder must be a function)")
                return False
            limit = self.config["max_plugin_apps"]
            if name not in self.gui_apps and len(self.gui_apps) >= limit:
                print(f"{label}: rejected app '{name}' (at most {limit} plugin apps)")
                return False
            icon = icon if isinstance(icon, str) and 0 < len(icon) <= 2 else name[0].upper()
            color = color if isinstance(color, str) and APP_COLOR_RE.match(color) else "#5e5ce6"
            if (isinstance(size, (tuple, list)) and len(size) == 2
                    and all(isinstance(v, int) and 240 <= v <= 2000 for v in size)):
                size = (size[0], size[1])
            else:
                size = (560, 400)
            self.gui_apps[name] = dict(builder=builder, icon=icon, color=color, size=size, source=source)
            registered_apps.append(name)
            if self.on_apps_changed is not None:
                self.on_apps_changed()
            elif not noted:
                noted.append(1)                      # say it once per plugin, not once per app
                print(f"{label}: app '{name}' is registered, but apps only appear in the graphical "
                      f"desktop (type gui, start with python main.py --gui, or call request_gui() to ask the user).")
            return True
        return register_app

    def plugin_sandbox_on(self):
        """Are plugins nobody approved run in the sandbox for the logged-in user? (host switch AND the user's own switch)"""
        if self.remote:
            return True
        prefs = self._cmd_prefs or {}
        return bool(self.config["plugin_sandbox"]) and not prefs.get("unsandboxed")

    def plugin_mode(self, name, digest):
        """How a plugin file is loaded: "trusted" (inside TerminalOS: an administrator approved exactly this file by
        SHA-256, or the sandbox is switched off for this user / host), "sandbox" (own process, read-only) or "refused"."""
        entry = self.approved_host_plugins().get(name)
        if entry is not None and digest and entry["sha256"] == digest:
            return "trusted"
        if not self.remote and digest and OFFICIAL_PLUGIN_SHA256.get(name) == digest:
            return "trusted"                       # shipped with TerminalOS, byte for byte
        if digest and self._market_trusted(name, digest):
            return "trusted"                       # an Official plugin of the marketplace, installed here, bytes unchanged (visitors: the live library must agree)
        if self.remote:
            return "sandbox" if self.config["host_user_plugins"] == "sandbox" else "refused"
        if digest and self.current_user and self.perms_trusted(name, digest):
            return "trusted"                       # a local administrator allowed exactly this file to leave the sandbox (plugin permissions)
        return "sandbox" if self.plugin_sandbox_on() else "trusted"

    def can_switch_sandbox_off(self):
        """May the person at this keyboard switch THEIR sandbox off? Never a visitor, never a script / plugin / app."""
        return not self.remote and self._automated_depth() == 0 and self.current_user is not None and bool(self.config["plugin_sandbox"])

    def set_user_sandbox(self, on):
        """Switch the sandbox on / off for the logged-in user (their own plugins only). Returns True if saved."""
        if self._cmd_prefs is None or not self._prefs_user or self.current_user is None or self.remote:
            return False
        if not on and self._automated_depth() > 0:
            return False
        with self._lock:
            self._cmd_prefs["unsandboxed"] = not on
            return self._save_command_prefs()

    def _close_sandboxes(self):
        boxes, self._sandboxes = list(self._sandboxes.values()), {}
        for box in boxes:
            try:
                box.close()
            except Exception:
                pass
        self._plugin_trust.clear()

    def _clear_plugin_commands(self):
        self._close_sandboxes()
        for key in list(self.plugin_commands):
            self.commands.pop(key, None)
            self.command_help.pop(key, None)
        self.plugin_commands.clear()
        self._plugin_pool.clear()
        self._plugin_order.clear()
        self._cmd_prefs, self._prefs_user = None, None
        if self.gui_apps:
            self.gui_apps.clear()
            if self.on_apps_changed is not None:
                self.on_apps_changed()
        self.flashed_plugins.clear()
        self._plugin_manager.flashed_via_pm.clear()
        self._gui_request = None
        self._gui_refused.clear()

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

    @staticmethod
    def _venv_ready(venv_dir):
        """A finished venv has pip; a half-built one (program closed mid-way) does not and is rebuilt."""
        return any(os.path.exists(os.path.join(venv_dir, *part))
                   for part in (("bin", "pip"), ("Scripts", "pip.exe")))

    def _ensure_user_venv(self, username):
        """Make sure the user's private venv exists (takes seconds the first time). Safe from any thread:
        a second caller (e.g. `pip` while the background build runs) waits for the first."""
        venv_dir = self._user_venv(username)
        with self._venv_guard:
            lock = self._venv_locks.setdefault(username, threading.Lock())
        with lock:
            if self._venv_ready(venv_dir):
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

    def _ensure_user_venv_background(self, username):
        if self.remote or self.live:      # remote visitors / the live guest cannot use pip: no environment is built
            return
        """Same, but never makes the shell wait: login / root switch / new account start it in the background
        (the desktop used to look frozen for several seconds on a user's first login)."""
        if self._venv_ready(self._user_venv(username)):
            return
        threading.Thread(target=self._ensure_user_venv, args=(username,), daemon=True,
                         name="venv-" + username).start()

    def _inside_boundary(self, path):
        """Users stay inside their own home; root stays inside ./home.
        realpath() is used so symlinks cannot point outside the boundary."""
        if self.current_user is None:
            return False
        base = self.home_root if self._is_root() else self._user_home(self.current_user)
        base = os.path.realpath(base)
        real = os.path.realpath(path)
        if real == base or real.startswith(base + os.sep):
            return True
        nas = self.nas_root(create=False)
        return real == nas or real.startswith(nas + os.sep)             # the shared NAS belongs to everyone who is logged in

    # ------------------------------------------------------------- the virtual NAS "Shared" and the "All" disk
    def nas_root(self, create=True):
        """Real path of ./home/.nas (the folder behind Files > Shared). Created on demand."""
        path = os.path.join(self.home_root, NAS_DIR)
        if create:
            try:
                os.makedirs(path, exist_ok=True)
            except OSError:
                pass
        return os.path.realpath(path)

    def disk_root(self, disk):
        """Real path of a file-manager disk for the logged-in account, or None: 'user' (own home; ./home for root),
        'shared' (everyone), 'all' (every account's folder; administrators only)."""
        if self.current_user is None:
            return None
        if disk == "user":
            try:
                return os.path.realpath(self.home_root if self._is_root() else self._user_home(self.current_user))
            except ValueError:
                return None
        if disk == "shared":
            return self.nas_root()
        if disk == "all" and self.can_administer():
            return os.path.realpath(self.home_root)
        return None

    def disk_allows(self, disk, path):
        """May the file manager touch `path` on that disk? Real-path based. 'all' never reaches dot names (.passwd,
        .admins, .nas ...), only the account folders; 'user' is exactly the terminal's boundary."""
        root = self.disk_root(disk)
        if root is None:
            return False
        real = os.path.realpath(path)
        if not (real == root or real.startswith(root + os.sep)):
            return False
        if disk == "user":
            return self._inside_boundary(path)
        if disk == "all":
            parts = [p for p in os.path.relpath(real, root).split(os.sep) if p != "."]
            if any(p.startswith(".") for p in parts):
                return False
            return not parts or (self._valid_username(parts[0]) and parts[0] in self.users)
        return True

    def file_access_ok(self, path):
        """The terminal's boundary, the shared NAS, or (administrators) another account's folder through Files > All."""
        return self._inside_boundary(path) or self.disk_allows("all", path)

    def nas_usage(self, fresh=False):
        key = NAS_DIR
        cache = self.__dict__.setdefault("_storage_cache", {})
        now = time.monotonic()
        hit = cache.get(key)
        if hit and not fresh and now - hit[0] < self.STORAGE_CACHE_SECONDS:
            return hit[1]
        with self._lock:
            size = self._walk_size(self.nas_root())
            cache[key] = [now, size]
        return size

    # ------------------------------------------------------------- Trash and file history of Shared
    def _in_nas(self, path):
        nas = self.nas_root(create=False)
        real = os.path.realpath(path)
        return real != nas and real.startswith(nas + os.sep)

    def _nas_rel(self, path):
        return os.path.relpath(os.path.realpath(path), self.nas_root(create=False))

    def nas_keep_version(self, path):
        """Call BEFORE a file in Shared is overwritten: keeps the old bytes (the last `nas_history` versions)."""
        keep = self.config["nas_history"]
        if not keep or not self._in_nas(path) or not os.path.isfile(path) or os.path.islink(path):
            return
        try:
            rel = self._nas_rel(path)
            folder = os.path.join(self.home_root, HISTORY_DIR, hashlib.sha1(rel.encode("utf-8")).hexdigest())
            os.makedirs(folder, mode=0o700, exist_ok=True)
            if os.path.getsize(path) > 8 * 1024 * 1024:
                return
            ms = int(time.time() * 1000)
            while os.path.exists(os.path.join(folder, "%d-%s" % (ms, self.current_user or "unknown"))):
                ms += 1
            shutil.copy2(path, os.path.join(folder, "%d-%s" % (ms, self.current_user or "unknown")))
            with open(os.path.join(folder, "name"), "w", encoding="utf-8") as f:
                f.write(rel)
            versions = sorted(n for n in os.listdir(folder) if n != "name")
            for old in versions[:-keep]:
                os.remove(os.path.join(folder, old))
        except OSError:
            pass

    def nas_versions(self, path):
        """[(file name, time, user, size)] oldest first."""
        folder = os.path.join(self.home_root, HISTORY_DIR, hashlib.sha1(self._nas_rel(path).encode("utf-8")).hexdigest())
        out = []
        try:
            for n in sorted(os.listdir(folder)):
                if n == "name" or "-" not in n:
                    continue
                t, _, who = n.partition("-")
                try:
                    out.append((n, int(t) // 1000, who, os.path.getsize(os.path.join(folder, n))))
                except (ValueError, OSError):
                    continue
        except OSError:
            pass
        return out

    def nas_restore_version(self, path, name):
        folder = os.path.join(self.home_root, HISTORY_DIR, hashlib.sha1(self._nas_rel(path).encode("utf-8")).hexdigest())
        src = os.path.join(folder, os.path.basename(name))
        if not os.path.isfile(src) or os.path.islink(src):
            return "no such version"
        problem = self.storage_problem(path, os.path.getsize(src))
        if problem:
            return problem
        self.nas_keep_version(path)
        shutil.copyfile(src, path)
        return None

    def nas_trash(self, path):
        """Move a file or folder of Shared into the Trash instead of deleting it. Returns True when it did."""
        if not self._in_nas(path) or os.path.islink(path) or not os.path.lexists(path):
            return False
        trash = os.path.join(self.home_root, TRASH_DIR)
        item = "%d-%s" % (int(time.time()), secrets.token_hex(3))
        try:
            os.makedirs(os.path.join(trash, item), mode=0o700, exist_ok=True)
            size = os.path.getsize(path) if os.path.isfile(path) else self._walk_size(path)
            meta = {"rel": self._nas_rel(path), "by": self.current_user or "?", "at": int(time.time()),
                    "dir": os.path.isdir(path), "size": size}
            os.rename(path, os.path.join(trash, item, "data"))
            with open(os.path.join(trash, item, "meta.json"), "w", encoding="utf-8") as f:
                json.dump(meta, f)
        except OSError:
            return False
        self.trash_cleanup()
        self.__dict__.setdefault("_storage_cache", {}).pop(NAS_DIR, None)
        return True

    def trash_items(self):
        """[(id, meta)] newest first."""
        trash = os.path.join(self.home_root, TRASH_DIR)
        out = []
        try:
            names = os.listdir(trash)
        except OSError:
            return out
        for n in names:
            try:
                with open(os.path.join(trash, n, "meta.json"), encoding="utf-8") as f:
                    meta = json.load(f)
                if isinstance(meta, dict) and isinstance(meta.get("rel"), str):
                    out.append((n, meta))
            except (OSError, ValueError):
                continue
        out.sort(key=lambda it: it[1].get("at", 0), reverse=True)
        return out

    def trash_cleanup(self):
        """Forget what is older than `nas_trash_days` and keep the Trash under `nas_trash_mb`."""
        days, cap = self.config["nas_trash_days"], self.config["nas_trash_mb"] * 1048576
        trash = os.path.join(self.home_root, TRASH_DIR)
        items = self.trash_items()
        now, total = time.time(), sum(int(m.get("size", 0) or 0) for _, m in items)
        for item, meta in reversed(items):              # oldest first
            expired = days and now - meta.get("at", now) > days * 86400
            if expired or total > cap:
                total -= int(meta.get("size", 0) or 0)
                shutil.rmtree(os.path.join(trash, item), ignore_errors=True)

    def trash_restore(self, item):
        """Put a trashed thing back where it was (never over something that exists). Returns (ok, message)."""
        if not re.fullmatch(r"[0-9]+-[0-9a-f]{6}", item or ""):
            return False, "no such item"
        trash = os.path.join(self.home_root, TRASH_DIR, item)
        try:
            with open(os.path.join(trash, "meta.json"), encoding="utf-8") as f:
                meta = json.load(f)
            rel = meta["rel"]
        except (OSError, ValueError, KeyError):
            return False, "no such item"
        nas = self.nas_root()
        dest = os.path.realpath(os.path.join(nas, rel))
        if not dest.startswith(nas + os.sep):
            return False, "that item cannot be restored"
        if os.path.lexists(dest):
            base, ext = os.path.splitext(dest)
            n = 1
            while os.path.lexists("%s (restored %d)%s" % (base, n, ext)):
                n += 1
            dest = "%s (restored %d)%s" % (base, n, ext)
        problem = self.storage_problem(dest, int(meta.get("size", 0) or 0))
        if problem:
            return False, problem
        try:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            os.rename(os.path.join(trash, "data"), dest)
        except OSError as e:
            return False, e.strerror or "cannot restore"
        shutil.rmtree(trash, ignore_errors=True)
        self.__dict__.setdefault("_storage_cache", {}).pop(NAS_DIR, None)
        return True, os.path.relpath(dest, nas)

    def _cmd_trash(self, args):
        """trash | trash restore <id> | trash empty   (Shared's Trash: deleted files wait here)"""
        if self.current_user is None:
            print("trash: log in first.")
            return
        self.trash_cleanup()
        if args and args[0] == "restore":
            if len(args) != 2:
                print("usage: trash restore <id>")
                return
            ok, msg = self.trash_restore(args[1])
            print(f"restored to ~shared/{msg}" if ok else f"trash: {msg}")
            return
        if args and args[0] == "empty":
            if not self.can_administer():
                print("trash: only administrators can empty the Trash.")
                return
            shutil.rmtree(os.path.join(self.home_root, TRASH_DIR), ignore_errors=True)
            print("Trash emptied.")
            return
        if args:
            print("usage: trash | trash restore <id> | trash empty")
            return
        items = self.trash_items()
        if not items:
            print("The Trash of Shared is empty.")
            return
        days = self.config["nas_trash_days"]
        print(f"Deleted from Shared ({'kept %d days' % days if days else 'kept until emptied'}):")
        for item, meta in items:
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(meta.get("at", 0)))
            print(f"  {item:<18} {meta['rel']}{'/' if meta.get('dir') else ''}   {when} by {meta.get('by', '?')}")
        print("Bring one back with: trash restore <id>")

    def _cmd_versions(self, args):
        """versions <file in Shared> | versions <file> restore <name>"""
        if not args:
            print("usage: versions <file in ~shared> [restore <version>]")
            return
        target = self._resolve(args[0])
        if target is None:
            return
        if not self._in_nas(target):
            print("versions: only files in Shared keep earlier versions.")
            return
        if len(args) >= 3 and args[1] == "restore":
            err = self.nas_restore_version(target, args[2])
            print(f"versions: {err}" if err else "Restored.")
            return
        items = self.nas_versions(target)
        if not items:
            print("No earlier versions.")
            return
        for n, t, who, size in items:
            print(f"  {n:<24} {time.strftime('%Y-%m-%d %H:%M', time.localtime(t))} by {who}  {size} bytes")
        print("Restore one with: versions <file> restore <version>")

    # ------------------------------------------------------------- find (search the person's files and Shared)
    SEARCH_TEXT_EXT = frozenset({".txt", ".md", ".py", ".json", ".csv", ".cf", ".log", ".html", ".css", ".js", ".ini", ".cfg", ".yml", ".yaml", ".xml", ""})

    def search_files(self, query, disks=("user", "shared"), limit=None):
        """Look for `query` (case-insensitive) in file NAMES and in the text of small files of the logged-in account and of
        Shared. Bounded (files looked at, size of each, results); no links, no dot names, no venv. -> [dict]"""
        query = (query or "").strip().lower()
        if self.current_user is None or len(query) < 2 or len(query) > 100:
            return []
        limit = limit or self.config["search_results"]
        budget = self.config["search_files"]
        hits = []
        for disk in disks:
            root = self.disk_root(disk)
            if root is None or not os.path.isdir(root):
                continue
            stack = [root]
            while stack and budget > 0 and len(hits) < limit:
                folder = stack.pop()
                try:
                    entries = sorted(os.scandir(folder), key=lambda e: e.name)
                except OSError:
                    continue
                for e in entries:
                    if budget <= 0 or len(hits) >= limit:
                        break
                    if e.name.startswith(".") or (folder == root and disk == "user" and e.name == "venv"):
                        continue
                    budget -= 1
                    try:
                        if e.is_symlink():
                            continue
                        rel = os.path.relpath(e.path, root)
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                            if query in e.name.lower():
                                hits.append({"disk": disk, "path": rel, "kind": "name", "line": 0, "text": "", "dir": True})
                            continue
                        if query in e.name.lower():
                            hits.append({"disk": disk, "path": rel, "kind": "name", "line": 0, "text": "", "dir": False})
                            continue
                        if os.path.splitext(e.name)[1].lower() not in self.SEARCH_TEXT_EXT or e.stat(follow_symlinks=False).st_size > 262144:
                            continue
                        with open(e.path, "r", encoding="utf-8", errors="strict") as f:
                            for n, line in enumerate(f, 1):
                                if query in line.lower():
                                    hits.append({"disk": disk, "path": rel, "kind": "text", "line": n,
                                                 "text": "".join(ch if ch.isprintable() else " " for ch in line.strip())[:120], "dir": False})
                                    break
                                if n > 4000:
                                    break
                    except (OSError, UnicodeError):
                        continue
        return hits

    def _cmd_find(self, args):
        """find <text>: file names and file contents in your folder and in Shared"""
        if self.current_user is None:
            print("find: log in first.")
            return
        query = " ".join(args).strip()
        if len(query) < 2:
            print("usage: find <text>   (at least 2 letters; looks in your folder and in Shared)")
            return
        hits = self.search_files(query)
        if not hits:
            print("Nothing found.")
            return
        for h in hits:
            where = ("~shared/" if h["disk"] == "shared" else "") + h["path"] + ("/" if h["dir"] else "")
            print(f"  {where}" + (f":{h['line']}  {h['text']}" if h["kind"] == "text" else ""))
        if len(hits) >= self.config["search_results"]:
            print(f"(first {len(hits)} results)")

    # ------------------------------------------------------------- lessons
    def lesson_files(self):
        """{id: path} of the lesson files next to the program."""
        folder = os.path.join(os.path.dirname(os.path.abspath(__file__)), LESSONS_DIR)
        out = {}
        try:
            for n in sorted(os.listdir(folder)):
                if n.endswith(".txt") and n != "README.txt" and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,59}", n):
                    out[n[:-4]] = os.path.join(folder, n)
        except OSError:
            pass
        return out

    def load_lesson(self, lid):
        """-> {title, about, steps: [{text, checks: [(kind, args)]}]} or None. Unknown check kinds are dropped."""
        path = self.lesson_files().get(lid)
        if not path:
            return None
        lesson = {"id": lid, "title": lid, "about": "", "steps": []}
        try:
            with open(path, encoding="utf-8") as f:
                lines = f.read(65536).splitlines()
        except (OSError, UnicodeError):
            return None
        for raw in lines:
            key, _, value = raw.partition(":")
            key, value = key.strip().lower(), value.strip()
            if key == "title":
                lesson["title"] = value[:80]
            elif key == "about":
                lesson["about"] = value[:200]
            elif key == "step":
                lesson["steps"].append({"text": value[:300], "checks": []})
            elif key == "check" and lesson["steps"]:
                parts = value.split(None, 2)
                if parts and parts[0] in ("dir", "exists", "contains", "lines", "shared-contains-any"):
                    lesson["steps"][-1]["checks"].append((parts[0], parts[1:]))
        return lesson if lesson["steps"] else None

    def _lesson_state(self):
        try:
            with open(os.path.join(self._user_home(self.current_user), LESSON_STATE_FILE), encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _lesson_save(self, state):
        try:
            tmp = os.path.join(self._user_home(self.current_user), LESSON_STATE_FILE + ".tmp%d" % os.getpid())
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(state, f)
            os.replace(tmp, os.path.join(self._user_home(self.current_user), LESSON_STATE_FILE))
        except OSError:
            pass

    def _lesson_check(self, kind, args):
        """Only LOOKS at files, always inside the person's boundary (or Shared)."""
        try:
            if kind == "shared-contains-any":
                word = (args[0] if args else "").lower()
                nas = self.nas_root(create=False)
                for n in os.listdir(nas)[:200]:
                    p = os.path.join(nas, n)
                    if os.path.isfile(p) and not os.path.islink(p) and os.path.getsize(p) < 65536:
                        with open(p, encoding="utf-8", errors="ignore") as f:
                            if word and word in f.read().lower():
                                return True
                return False
            if not args:
                return False
            base = self._user_home(self.current_user)
            raw = args[0]
            path = os.path.join(self.nas_root(create=False), raw[8:]) if raw.startswith("~shared/") or raw == "~shared" else os.path.join(base, raw)
            path = os.path.abspath(path)
            if not self._inside_boundary(path):
                return False
            if kind == "dir":
                return os.path.isdir(path)
            if kind == "exists":
                return os.path.exists(path)
            if not os.path.isfile(path) or os.path.getsize(path) > 262144:
                return False
            with open(path, encoding="utf-8", errors="ignore") as f:
                body = f.read()
            if kind == "contains":
                return len(args) > 1 and args[1].lower() in body.lower()
            if kind == "lines":
                return len(args) > 1 and args[1].isdigit() and len(body.splitlines()) >= int(args[1])
        except OSError:
            return False
        return False

    def lesson_progress(self, lid):
        """-> (done steps, total) counting from step 1: a step counts when ALL its checks pass."""
        lesson = self.load_lesson(lid)
        if not lesson:
            return 0, 0
        done = 0
        for step in lesson["steps"]:
            if step["checks"] and all(self._lesson_check(k, a) for k, a in step["checks"]):
                done += 1
            else:
                break
        return done, len(lesson["steps"])

    def _cmd_lesson(self, args):
        """lesson | lesson start <name> | lesson check | lesson stop"""
        if self.current_user is None or self._is_root():
            print("lesson: log in as a person first.")
            return
        files = self.lesson_files()
        state = self._lesson_state()
        if not args:
            if not files:
                print("There are no lessons on this computer.")
                return
            for lid in files:
                les = self.load_lesson(lid)
                if not les:
                    continue
                done, total = self.lesson_progress(lid)
                mark = "done" if done == total else f"{done}/{total}"
                print(f"  {lid:<16} {les['title']}  [{mark}]  {les['about']}")
            print("Start one with: lesson start <name>")
            return
        if args[0] == "start" and len(args) == 2:
            les = self.load_lesson(args[1])
            if not les:
                print("lesson: no such lesson.")
                return
            state["current"] = args[1]
            self._lesson_save(state)
            self._lesson_show(les)
            return
        if args[0] == "stop":
            state.pop("current", None)
            self._lesson_save(state)
            print("Lesson stopped. Your progress is kept (it is read from your files).")
            return
        if args[0] in ("check", "show"):
            lid = state.get("current")
            les = self.load_lesson(lid) if lid else None
            if not les:
                print("No lesson started. Try: lesson start first-steps")
                return
            done, total = self.lesson_progress(lid)
            if done >= total:
                print(f"Lesson '{les['title']}' is finished. Well done!")
                state.pop("current", None)
                state.setdefault("done", [])
                if lid not in state["done"]:
                    state["done"].append(lid)
                self._lesson_save(state)
                return
            if args[0] == "check":
                print(f"{done} of {total} steps done." if done else "Not yet - read the step again.")
            self._lesson_show(les, done)
            return
        print("usage: lesson | lesson start <name> | lesson check | lesson stop")

    def _lesson_show(self, les, done=None):
        if done is None:
            done = self.lesson_progress(les["id"])[0]
        print(f"== {les['title']} ==")
        for i, step in enumerate(les["steps"]):
            mark = "x" if i < done else (">" if i == done else " ")
            print(f" [{mark}] {i + 1}. {step['text']}")
        if done < len(les["steps"]):
            print("Type: lesson check")

    # ------------------------------------------------------------- plugin toolkit
    PLUGIN_TEMPLATE = (
        '# terminalos-permissions: own-data\n'
        '"""%(name)s - a TerminalOS plugin. Flash it with:  pm flash %(name)s.py"""\n\n'
        'def hello(args):\n'
        '    print("Hello from %(name)s!", " ".join(args))\n'
        '    count = int(load_data("count.txt") or "0") + 1\n'
        '    save_data("count.txt", str(count))\n'
        '    print("You have run me %%d time(s)." %% count)\n\n\n'
        'register_command("%(name)s", hello, "Says hello and counts how often you ran it")\n')

    def plugin_scan(self, code):
        """Static look at plugin source (NOT a security test: it shows what the code seems to want). -> dict"""
        import ast
        report = {"ok": True, "error": "", "commands": [], "apps": [], "needs": set(), "notes": [], "declared": set(), "blocked": []}
        for line in code.splitlines()[:40]:
            m = re.match(r"\s*#\s*terminalos-permissions\s*:\s*(.*)", line)
            if m:
                report["declared"] |= {p.strip() for p in m.group(1).split(",") if p.strip()}
        try:
            tree = ast.parse(code)
        except SyntaxError as e:
            report.update(ok=False, error=f"line {e.lineno}: {e.msg}")
            return report
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                mods = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                for m in mods:
                    top = m.split(".")[0]
                    if top in ("socket", "subprocess", "ctypes", "multiprocessing", "ssl", "http", "urllib", "ftplib", "smtplib", "requests"):
                        report["blocked"].append(f"line {node.lineno}: import {m} (the sandbox refuses it)")
                    if top == "tkinter":
                        report["needs"].add("apps")
                        report["notes"].append(f"line {node.lineno}: tkinter is for app windows")
            elif isinstance(node, ast.Call):
                fn = node.func
                name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
                if name == "register_command" and node.args and isinstance(node.args[0], ast.Constant):
                    report["commands"].append(str(node.args[0].value))
                elif name == "register_app" and node.args and isinstance(node.args[0], ast.Constant):
                    report["apps"].append(str(node.args[0].value))
                    report["needs"].add("apps")
                elif name in ("save_data", "load_data", "list_data", "delete_data"):
                    report["needs"].add("own-data")
                elif name == "terminal_run":
                    report["needs"].add("terminal-read")
                elif name == "request_gui":
                    report["needs"].add("apps")
                    report["notes"].append(f"line {node.lineno}: request_gui is not available in the sandbox")
                elif name == "require_root":
                    report["notes"].append(f"line {node.lineno}: require_root is not available in the sandbox")
                elif name in ("open", "exec", "eval", "__import__", "system", "popen"):
                    report["notes"].append(f"line {node.lineno}: {name}() - the sandbox allows reading only inside your own folder; it cannot write")
        if not report["commands"] and not report["apps"]:
            report["notes"].append("no register_command / register_app call found: the plugin would add nothing")
        return report

    def _cmd_plugin(self, args):
        """plugin new <name> | plugin check <file> | plugin pack <file>"""
        if self.current_user is None or self._is_root():
            print("plugin: log in as a person first.")
            return
        if not args or args[0] not in ("new", "check", "pack") or len(args) != 2:
            print("usage: plugin new <name>      make a small starter plugin in your folder\n"
                  "       plugin check <file>    show what a plugin file seems to need and what the sandbox refuses\n"
                  "       plugin pack <file>     make a Marketplace folder (plugin file + plugin.json + README) in your folder")
            return
        action, arg = args
        if action == "new":
            if not re.fullmatch(r"[a-z][a-z0-9_]{1,30}", arg) or arg in self._builtin_commands:
                print("plugin: the name must be 2-31 lowercase letters, digits or _, start with a letter, and not be a built-in command.")
                return
            target = self._resolve(arg + ".py")
            if target is None:
                return
            if os.path.exists(target):
                print(f"plugin: {arg}.py already exists.")
                return
            body = self.PLUGIN_TEMPLATE % {"name": arg}
            if not self._write_allowed(target, len(body.encode("utf-8")), "plugin"):
                return
            with open(target, "w", encoding="utf-8") as f:
                f.write(body)
            print(f"Made {arg}.py. Try it:  plugin check {arg}.py   then   pm flash {arg}.py   then   {arg}")
            return
        path = self._resolve(arg)
        if path is None:
            return
        if not os.path.isfile(path) or os.path.getsize(path) > 500 * 1024:
            print("plugin: no such file (or it is bigger than 500 KB).")
            return
        try:
            with open(path, encoding="utf-8") as f:
                code = f.read()
        except (OSError, UnicodeError):
            print("plugin: cannot read that file.")
            return
        report = self.plugin_scan(code)
        if action == "check":
            if not report["ok"]:
                print("Syntax error: " + report["error"])
                return
            print(f"Commands: {', '.join(report['commands']) or '-'}")
            print(f"Apps: {', '.join(report['apps']) or '-'}")
            print(f"Seems to need: {', '.join(sorted(report['needs'])) or 'nothing special'}")
            print(f"Declared in the header: {', '.join(sorted(report['declared'])) or 'nothing'}")
            for missing in sorted(report["needs"] - report["declared"]):
                print(f"  ! the code uses '{missing}' but the header does not ask for it")
            for extra in sorted(report["declared"] - report["needs"] - {"outside-sandbox"}):
                print(f"  - the header asks for '{extra}' but nothing in the code seems to use it")
            for line in report["blocked"] + report["notes"]:
                print("  * " + line)
            print("This is a quick look at the text, not a security test: the sandbox decides what really runs.")
            return
        if not report["ok"] or not report["commands"] and not report["apps"]:
            print("plugin pack: fix the plugin first (plugin check " + arg + ").")
            return
        name = os.path.splitext(os.path.basename(path))[0]
        out = os.path.join(os.path.dirname(path), name + "-pack")
        if os.path.exists(out):
            print(f"plugin pack: {os.path.basename(out)} already exists.")
            return
        meta = {"name": name, "version": "1.0", "author": self.current_user, "description": "A TerminalOS plugin.",
                "permissions": sorted(report["declared"] | report["needs"])}
        files = {os.path.basename(path): code, "plugin.json": json.dumps(meta, indent=2) + "\n",
                 "README.md": f"# {name}\n\nCommands: {', '.join(report['commands']) or '-'}\n\nInstall: pm flash {os.path.basename(path)}\n"}
        if not self._write_allowed(out, sum(len(v.encode('utf-8')) for v in files.values()), "plugin"):
            return
        os.makedirs(out)
        for n, body in files.items():
            with open(os.path.join(out, n), "w", encoding="utf-8") as f:
                f.write(body)
        print(f"Made {os.path.basename(out)}/ with {', '.join(files)}. Edit plugin.json (author, description), then send it to the plugin library by pull request.")

    # ------------------------------------------------------------- notifications
    def _notify_path(self):
        return os.path.join(self._user_home(self.current_user), NOTIFY_FILE)

    def notify_add(self, text, source="system", user=None):
        """Store one notification for `user` (default: the logged-in one). Bounded: 100 items, text 200 chars."""
        user = user or self.current_user
        if not user or not self._valid_username(user) or user not in self.users:
            return False
        clean = "".join(ch if ch.isprintable() else " " for ch in str(text))[:200].strip()
        src = re.sub(r"[^A-Za-z0-9 _.-]", "", str(source))[:30] or "system"
        if not clean:
            return False
        path = os.path.join(self._user_home(user), NOTIFY_FILE)
        try:
            with open(path, encoding="utf-8") as f:
                items = json.load(f)
            if not isinstance(items, list):
                items = []
        except (OSError, ValueError):
            items = []
        items.append({"at": int(time.time()), "src": src, "text": clean, "seen": False})
        items = items[-100:]
        try:
            tmp = path + ".tmp%d" % os.getpid()
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(items, f)
            os.replace(tmp, path)
        except OSError:
            return False
        return True

    def notifications(self):
        """-> list of {at, src, text, seen} for the logged-in person: the stored ones plus the live ones (unread chat messages,
        an update notice for administrators)."""
        if self.current_user is None or self._is_root():
            return []
        try:
            with open(self._notify_path(), encoding="utf-8") as f:
                stored = json.load(f)
            stored = [i for i in stored if isinstance(i, dict) and isinstance(i.get("text"), str)] if isinstance(stored, list) else []
        except (OSError, ValueError):
            stored = []
        live = []
        try:
            chat = _load_chat_layer()
            unread = chat.ChatStore(self).unread_total(self.current_user)
            if unread:
                live.append({"at": int(time.time()), "src": "chat", "text": f"{unread} unread chat message(s)", "seen": False, "live": True})
        except Exception:
            pass
        try:
            if self.can_administer():
                with open(os.path.join(self.home_root, UPDATE_NOTICE_FILE), encoding="utf-8") as f:
                    note = json.load(f)
                if isinstance(note, dict) and isinstance(note.get("version"), str) and _version_tuple(note["version"]) > _version_tuple(VERSION):
                    live.append({"at": int(note.get("at", 0) or 0), "src": "update", "text": f"Version {note['version'][:10]} is available (update)", "seen": False, "live": True})
        except (OSError, ValueError, TypeError):
            pass
        return live + sorted(stored, key=lambda i: i.get("at", 0), reverse=True)

    def _cmd_notify(self, args):
        """notify | notify clear | notify add <text>   (a plugin or script cannot send; `notify add` sends YOU a note)"""
        if self.current_user is None or self._is_root():
            print("notify: log in as a person first.")
            return
        if args and args[0] == "clear":
            try:
                os.remove(self._notify_path())
            except OSError:
                pass
            print("Notifications cleared.")
            return
        if args and args[0] == "add":
            if self._automated_depth() > 0:
                print("notify: only a person can add a note here.")
                return
            if len(args) < 2:
                print("usage: notify add <text>")
                return
            print("Saved." if self.notify_add(" ".join(args[1:]), "note") else "notify: could not save that.")
            return
        items = self.notifications()
        if not items:
            print("No notifications.")
            return
        for i in items[:30]:
            when = time.strftime("%m-%d %H:%M", time.localtime(i.get("at", 0))) if i.get("at") else "     now"
            print(f"  {when}  [{i.get('src', '?')}] {i['text']}")

    def _resolve(self, arg):
        if arg == "~shared" or arg.startswith("~shared/"):
            arg = os.path.join(self.nas_root(), arg[8:])
        elif arg == "~":
            arg = self._user_home(self.current_user) if not self._is_root() else self.home_root
        elif arg.startswith("~/"):
            base = self._user_home(self.current_user) if not self._is_root() else self.home_root
            arg = os.path.join(base, arg[2:])
        target = os.path.abspath(os.path.join(self.cwd, arg))
        if not self._inside_boundary(target):
            print("Access Denied: path is outside your home directory.")
            return None
        return target

    # ------------------------------------------------------------- storage limits
    # storage_user_mb / storage_total_mb (config.cf). Usage is counted by walking the folders (no symlinks followed,
    # bounded) and cached for a few seconds; a passed check adds its own bytes to the cache, so a loop of writes is
    # counted too. Every write the app does on a user's behalf (write, TextEdit, uploads, the inline editor) calls
    # storage_problem(). Code that runs in-process (the external editor, approved plugins) is NOT metered while it
    # writes: it is caught by the next metered write, and the dashboard shows the usage.
    STORAGE_WALK_LIMIT = 200_000      # entries counted per walk
    STORAGE_CACHE_SECONDS = 3.0

    def _walk_size(self, root, skip_top=()):
        total, seen = 0, 0
        stack = [root]
        while stack and seen < self.STORAGE_WALK_LIMIT:
            folder = stack.pop()
            try:
                with os.scandir(folder) as it:
                    for entry in it:
                        seen += 1
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                if folder == root and entry.name in skip_top:
                                    continue
                                stack.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                total += entry.stat(follow_symlinks=False).st_size
                        except OSError:
                            continue
            except OSError:
                continue
        return total

    def storage_usage(self, user=None, fresh=False):
        """Bytes used by one account's folder (user given; its venv is not counted) or by all of ./home (user None)."""
        key = user or "*"
        cache = self.__dict__.setdefault("_storage_cache", {})
        now = time.monotonic()
        hit = cache.get(key)
        if hit and not fresh and now - hit[0] < self.STORAGE_CACHE_SECONDS:
            return hit[1]
        with self._lock:
            if user is None:
                size = self._walk_size(self.home_root, skip_top=(NAS_DIR,))
            else:
                size = self._walk_size(self._user_home(user), skip_top=("venv",))
            cache[key] = [now, size]
        return size

    def storage_limits(self):
        """(per user bytes, total bytes); 0 = no limit."""
        return (self.config["storage_user_mb"] * 1024 * 1024, self.config["storage_total_mb"] * 1024 * 1024)

    def storage_problem(self, path, add=0):
        """None if writing `add` more bytes at `path` is fine, else a sentence for the user. Root is exempt."""
        per_user, total = self.storage_limits()
        if (not per_user and not total and not self.config["nas_mb"]) or self.live:
            return None
        try:
            if self.current_user is not None and self._is_root():
                return None
            real = os.path.realpath(path)
            base = os.path.realpath(self.home_root)
            rel = os.path.relpath(real, base)
            owner = rel.split(os.sep)[0]
        except (OSError, ValueError):
            return None
        if rel.startswith("..") or owner in ("", "."):
            return None
        add = int(add)
        if add <= 0:
            return None                      # shrinking or rewriting a file is always allowed (it is how a full account gets room again)
        cache = self.__dict__.setdefault("_storage_cache", {})
        mb = lambda n: "%.1f MB" % (n / 1048576)
        if owner == NAS_DIR:                 # the shared NAS has its own limit
            limit = self.config["nas_mb"] * 1024 * 1024
            if limit:
                used = self.nas_usage()
                if used + add > limit:
                    return f"the shared disk is full ({mb(used)} of {mb(limit)}). Delete something from Shared first."
            if NAS_DIR in cache:
                cache[NAS_DIR][1] += add
            return None
        if per_user and self._valid_username(owner) and os.path.isdir(os.path.join(base, owner)):
            top = rel.split(os.sep)[1] if os.sep in rel else ""
            if top != "venv":
                used = self.storage_usage(owner)
                if used + add > per_user:
                    return f"storage limit reached: this account may use {mb(per_user)} and uses {mb(used)}. Delete something first."
        if total:
            used = self.storage_usage(None)
            if used + add > total:
                return f"the host's storage is full ({mb(used)} of {mb(total)}). Ask an administrator."
        for key in (owner, "*"):                       # count what is about to be written
            if key in cache:
                cache[key][1] += add
        return None

    def _write_allowed(self, path, add, who="write"):
        """Print the reason and return False when the storage limits forbid it (for terminal commands)."""
        problem = self.storage_problem(path, add)
        if problem:
            print(f"{who}: {problem}")
            return False
        return True

    def _cmd_quota(self, args):
        """quota [user]: how much storage the account uses and what the limits are."""
        if self.current_user is None:
            print("quota: log in first.")
            return
        user = self.current_user
        if args and args[0] != user:
            if not self.may_manage_account(args[0]):
                print("quota: you can only look at your own account.")
                return
            user = args[0]
        if user == "root" or not self._valid_username(user) or user not in self.users:
            print("quota: no such account.")
            return
        per_user, total = self.storage_limits()
        mb = lambda n: "%.2f MB" % (n / 1048576)
        used = self.storage_usage(user, fresh=True)
        print(f"{user}: {mb(used)} used" + (f" of {mb(per_user)} ({100 * used // per_user}%)" if per_user else " (no per-account limit)"))
        all_used = self.storage_usage(None, fresh=True)
        print(f"host: {mb(all_used)} used" + (f" of {mb(total)} ({100 * all_used // total}%)" if total else " (no total limit)"))
        nas_limit, nas_used = self.config["nas_mb"] * 1048576, self.nas_usage(fresh=True)
        print(f"Shared (virtual NAS, `~shared`): {mb(nas_used)} used" + (f" of {mb(nas_limit)} ({100 * nas_used // nas_limit}%)" if nas_limit else " (no limit)"))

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
                    if not name or not pw_hash:
                        continue
                    if not self._valid_username(name):
                        print(f"warning: skipping invalid account name in registry: {name!r}")
                        continue
                    self.users[name] = pw_hash
        except OSError as e:
            print(f"warning: could not read user registry: {e.strerror}")

    @contextlib.contextmanager
    def _accounts_txn(self):
        """Every change to accounts / administrators happens inside this. Several processes share home/ (every visitor
        of a shared host is one), each with its own copy of the lists in memory: saving a stale copy used to undo what
        another process had just written (a registration, a password change, a removed account, a revoked
        administrator). So the change takes a lock shared by all processes (home/.passwd.lock), re-reads both files,
        and only then edits and saves. Nested use is fine. If the files cannot be read, nothing is changed."""
        with self._lock:
            if getattr(self, "_txn_depth", 0) > 0:
                self._txn_depth += 1
                try:
                    yield
                finally:
                    self._txn_depth -= 1
                return
            lock = None
            try:
                lock = open(self.passwd_path + ".lock", "a")
                try:
                    os.chmod(self.passwd_path + ".lock", 0o600)
                except OSError:
                    pass
                try:
                    import fcntl
                    fcntl.flock(lock, fcntl.LOCK_EX)
                except ImportError:
                    pass
            except OSError:
                lock = None
            self._txn_depth = 1
            try:
                self._refresh_accounts()
                yield
            finally:
                self._txn_depth = 0
                if lock is not None:
                    try:
                        lock.close()                       # closing releases the flock
                    except OSError:
                        pass

    def _refresh_accounts(self):
        """Re-read home/.passwd and home/.admins into memory (raises OSError, changing nothing, if one is unreadable)."""
        users = {}
        if os.path.exists(self.passwd_path):
            with open(self.passwd_path, "r", encoding="utf-8") as f:
                for line in f:
                    name, _, pw_hash = line.strip().partition(":")
                    name, pw_hash = name.strip(), pw_hash.strip()
                    if name and pw_hash and self._valid_username(name):
                        users[name] = pw_hash
        admins = []
        if os.path.exists(self.admins_path):
            with open(self.admins_path, "r", encoding="utf-8") as f:
                for line in f:
                    n = line.strip()
                    if n in users and n not in admins:
                        admins.append(n)
        if not admins and users:
            admins = [next(iter(users))]
        self.users, self.admins = users, admins

    def _save_users(self):
        tmp_path = "%s.%d.%d.tmp" % (self.passwd_path, os.getpid(), threading.get_ident())
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                for name, pw_hash in self.users.items():
                    f.write(f"{name}:{pw_hash}\n")
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            os.replace(tmp_path, self.passwd_path)
        except OSError as e:
            print(f"warning: could not save user registry: {e.strerror}")
            return
        self._seal_data()

    # ------------------------------------------------------------- auth/users
    def accounts_full(self):
        """True when no more accounts may be made (host_max_accounts in hosting.cf). The first account is always allowed."""
        return bool(self.users) and len(self.users) >= self.config["host_max_accounts"]

    def register(self):
        if self.accounts_full():
            self._p(f"This system has reached its limit of {self.config['host_max_accounts']} accounts.")
            return False
        name = input(self.t("New username: ")).strip()
        if not self._new_username_ok(name) or name.lower() == "root":
            self._p("Invalid username (lowercase ASCII letters and digits only, "
                  f"max {MAX_USERNAME_LEN}).")
            return False
        # Case-insensitive: on macOS/Windows 'Alice' and 'alice' share one folder.
        if any(name.lower() == existing.lower() for existing in self.users):
            self._p("User already exists.")
            return False
        pw = input(self.t("New password: "))
        if not pw:
            self._p("Password cannot be empty.")
            return False
        self._add_account(name, pw)
        self._p(f"Account '{name}' created.")
        if self.default_admin() == name:
            self._p(f"'{name}' is the default administrator.")
        self._ensure_user_dirs(name)
        self._p("Preparing your isolated virtual environment in the background (pip waits for it if needed).")
        self._ensure_user_venv_background(name)
        return True

    def _add_account(self, name, pw):
        """Raises ValueError (the reason) if, once the files are re-read, the name is taken or the host is full."""
        with self._accounts_txn():
            if any(name.lower() == existing.lower() for existing in self.users):
                raise ValueError("User already exists.")
            if self.accounts_full():
                raise ValueError(f"This system has reached its limit of {self.config['host_max_accounts']} accounts.")
            first_account = not self.users
            self.users[name] = self._make_hash(pw)
            os.makedirs(self._user_home(name), exist_ok=True)
            self._save_users()
            if first_account or not self.admins:
                self.admins = [name]          # the first account ever created is the default admin
                self._save_admins()

    def create_account(self, name, pw, venv=True):
        """Make an account without asking anything (the installer, the live session). (ok, message).
        The first account ever created is the default administrator. venv=False: no Python environment is built."""
        name = str(name).strip()
        if self.accounts_full():
            return False, f"This system has reached its limit of {self.config['host_max_accounts']} accounts."
        if not self._new_username_ok(name) or name.lower() == "root":
            return False, f"Invalid username (lowercase ASCII letters and digits only, max {MAX_USERNAME_LEN})."
        if any(name.lower() == existing.lower() for existing in self.users):
            return False, "User already exists."
        if not pw:
            return False, "Password cannot be empty."
        try:
            self._add_account(name, pw)
        except ValueError as e:
            return False, str(e)
        except OSError as e:
            return False, f"could not save the account: {e.strerror}"
        self._ensure_user_dirs(name)
        if venv:
            self._ensure_user_venv_background(name)
        return True, ""

    guest = False                                   # True in a session that belongs to a temporary guest account

    def start_guest(self):
        """A visitor looks around without an account: a throw-away account with a random password and no way to write.
        Returns (True, name) or (False, reason). Needs host_guest; limited by host_guest_max and by the same per-address
        tries per hour as registering."""
        if not self.remote or not self.config["host_guest"] or not self.users:
            return False, "guest visits are switched off"
        peer = re.sub(r"[^0-9a-fA-F:.]", "", os.environ.get("TERMINALOS_PEER", "?"))[:45] or "?"
        if not self._register_rate_ok(peer, ".host_guest_visits.json", int(self.config["host_guest_per_hour"])):
            return False, "too many visits from your address; try again later"
        folder = os.path.join(self.home_root, GUEST_DIR)
        try:
            os.makedirs(folder, mode=0o700, exist_ok=True)
            if len([n for n in os.listdir(folder) if self._valid_username(n)]) >= int(self.config["host_guest_max"]):
                return False, "too many guests are visiting right now; try again in a few minutes"
        except OSError:
            return False, "guest visits are not available"
        for _ in range(5):
            name = "guest" + secrets.token_hex(3)
            ok, message = self.create_account(name, secrets.token_hex(16), venv=False)
            if ok:
                try:
                    with open(os.path.join(folder, name), "w", encoding="ascii") as f:
                        f.write("%d\n" % time.time())
                except OSError:
                    pass
                self.guest = True
                return True, name
            if "reached its limit" in message:
                return False, "this host has no room for more accounts"
        return False, "guest visits are not available"

    def end_guest(self, name):
        """Delete a guest account and everything of it (only accounts recorded in home/.guests)."""
        marker = os.path.join(self.home_root, GUEST_DIR, str(name))
        if not self._valid_username(name) or not os.path.isfile(marker):
            return False
        try:
            with self._accounts_txn():
                self.users.pop(name, None)
                self._save_users()
        except OSError:
            return False
        for p in (os.path.join(self.home_root, ACTIVITY_DIR, name), os.path.join(self.home_root, ".chat", name + ".jsonl"),
                  os.path.join(self.home_root, ".chat", name + ".state.json"), marker):
            try:
                os.remove(p)
            except OSError:
                pass
        try:
            home = self._user_home(name)
            if os.path.isdir(home) and not os.path.islink(home):
                shutil.rmtree(home)
        except (OSError, ValueError):
            pass
        return True

    def sweep_guests(self, max_age=7200):
        """Host: remove guest accounts whose visit ended without cleaning up (a crash) or that are older than max_age."""
        folder = os.path.join(self.home_root, GUEST_DIR)
        gone = []
        try:
            names = os.listdir(folder)
        except OSError:
            return gone
        connected = set()
        try:
            for s in ((self._read_host_sessions() or {}).get("sessions") or [])[:500]:
                if isinstance(s, dict) and isinstance(s.get("user"), str):
                    connected.add(s["user"])
        except Exception:
            pass
        for name in names:
            try:
                age = time.time() - os.path.getmtime(os.path.join(folder, name))
            except OSError:
                continue
            if name in connected or age < max_age:
                continue
            if self.end_guest(name):
                gone.append(name)
        return gone

    def remote_register(self, name, pw):
        """A visitor of the shared host makes their own standard account (host_register). (ok, message).
        Limits: the first account is never made remotely, at least 8 characters, at most host_max_accounts accounts,
        at most host_register_per_hour tries per address (the address comes from the host: TERMINALOS_PEER), and no
        Python environment is built for it (that costs ~20 MB and CPU on a small server)."""
        if not self.config["host_register"] or not self.users:
            return False, "creating accounts here is switched off"
        name, pw = str(name).strip(), str(pw)
        if len(pw) < 8 or len(pw) > 200:
            return False, "use a password of 8 to 200 characters"
        peer = re.sub(r"[^0-9a-fA-F:.]", "", os.environ.get("TERMINALOS_PEER", "?"))[:45] or "?"
        if not self._register_rate_ok(peer):
            return False, "too many tries from your address; try again later"
        if len(self.users) >= self.config["host_max_accounts"]:
            return False, "this host has no room for more accounts"
        ok, message = self.create_account(name, pw, venv=False)
        return (True, "Account '%s' created." % name) if ok else (False, message)

    def _register_rate_ok(self, peer, filename=".host_registrations.json", limit=None):
        """Count a registration attempt (or guest visit) of `peer`; False when it is over host_register_per_hour (or the
        given limit). Shared by every visitor process through a small locked file in home/."""
        path = os.path.join(self.home_root, filename)
        now = time.time()
        limit = int(self.config["host_register_per_hour"]) if limit is None else int(limit)
        lock = open(path + ".lock", "a")
        try:
            try:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX)
            except ImportError:
                pass
            try:
                with open(path, "r", encoding="utf-8") as f:
                    rows = json.load(f)
            except (OSError, ValueError):
                rows = []
            rows = [r for r in rows if isinstance(r, list) and len(r) == 2 and isinstance(r[0], (int, float)) and now - r[0] < 3600][-2000:]
            ok = sum(1 for r in rows if r[1] == peer) < limit
            if ok:
                rows.append([now, peer])
            try:
                with open(path + ".tmp", "w", encoding="utf-8") as f:
                    json.dump(rows, f)
                os.chmod(path + ".tmp", 0o600)
                os.replace(path + ".tmp", path)
            except OSError:
                pass
            return ok
        finally:
            lock.close()

    def authenticate(self):
        name = input(self.t("Username: ")).strip()
        pw = input(self.t("Password: "))
        if not self._check_login(name, pw):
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
        self._clear_plugin_commands()      # one user's plugin commands never leak to the next
        self._chat_seen = None
        self.note_activity(name)
        self.current_user = name
        self.hostname = self.system_name
        self.cwd = self._user_home(name)
        os.makedirs(self.cwd, exist_ok=True)
        self._ensure_user_dirs(name)
        self.load_command_prefs(name)
        if self.guest:
            self.commands = {k: v for k, v in self.commands.items() if k in GUEST_COMMANDS}     # a guest only looks
            return
        self._ensure_user_venv_background(name)
        self._auto_restore_pinned_plugins(name)

    def approved_host_plugins(self):
        """Plugins approved for remote sessions: name -> {"path", "sha256", "autoload"} (validated)."""
        out = {}
        try:
            with open(os.path.join(self.home_root, HOST_PLUGINS_FILE), "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return out
        if isinstance(data, dict):
            for name, e in data.items():
                if (isinstance(name, str) and re.match(r"^[A-Za-z0-9_.-]{1,60}\.py$", name) and isinstance(e, dict)
                        and isinstance(e.get("path"), str) and os.path.isabs(e["path"])
                        and isinstance(e.get("sha256"), str) and re.match(r"^[0-9a-f]{64}$", e["sha256"])):
                    out[name] = {"path": e["path"], "sha256": e["sha256"], "autoload": bool(e.get("autoload"))}
        return out

    def _remote_autoload(self, username):
        """Remote login: load the approved plugins marked autoload and the user's pinned ones that are approved."""
        approved = self.approved_host_plugins()
        names = [n for n, e in sorted(approved.items()) if e["autoload"]]
        try:
            with open(self._permanent_registry_path(username), "r", encoding="utf-8") as f:
                names += [ln.strip() for ln in f if ln.strip() in approved and ln.strip() not in names]
        except OSError:
            pass
        loaded = []
        for name in names[:10]:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self._plugin_manager._handle_flash([name])
            if "registered" in buf.getvalue() or "plugin ran" in buf.getvalue():
                loaded.append(name)
        if loaded:
            print("[login] Approved plugins loaded: " + ", ".join(loaded))

    def _auto_restore_pinned_plugins(self, username):
        if self.remote:
            self._remote_autoload(username)
            return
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
        self._perm_interactive = False                 # a plugin that asks for permissions waits until the person loads it
        try:
            for rel_name in pinned:
                self._plugin_manager._handle_flash([rel_name])
        finally:
            self._perm_interactive = True
        print(f"[login] Pinned plugin restore complete.\n")

    # --------------------------------------------------------------- commands
    # ---------------------------------------- installer, live session, factory reset, recovery
    def _load_system_name(self):
        """The computer name chosen at install time (home/.system.json); 'terminal' until then."""
        try:
            with open(os.path.join(self.home_root, SYSTEM_FILE), "r", encoding="utf-8") as f:
                name = json.load(f).get("hostname")
            if isinstance(name, str) and re.match(r"^[a-z][a-z0-9-]{0,23}$", name):
                return name
        except (OSError, ValueError, AttributeError):
            pass
        return "terminal"

    def is_installed(self):
        return bool(self.users)

    def enter_live_mode(self):
        """"Try TerminalOS": switch this Terminal into a throw-away world in a temporary folder with one account,
        'guest' (password 'guest'), the administrator of that world. Nothing of the real installation is touched
        and everything is deleted by leave_live_mode(). Only possible while nothing is installed."""
        if self.live or self.users or self.remote:
            return False, "a live session is only possible before TerminalOS is installed"
        import tempfile
        paths = ("home_root", "passwd_path", "admins_path", "root_pw_path", "seal_path", "boot_log_path")
        self._live_saved = {k: getattr(self, k) for k in paths}
        self._live_saved.update(config=self.config, alerts=self.boot_alerts, system_name=self.system_name)
        live_dir = os.path.realpath(tempfile.mkdtemp(prefix="terminalos-live-"))
        self.home_root = live_dir
        self.passwd_path = os.path.join(live_dir, ".passwd")
        self.admins_path = os.path.join(live_dir, ADMINS_FILE)
        self.root_pw_path = os.path.join(live_dir, ROOT_PW_FILE)
        self.seal_path = os.path.join(live_dir, BOOT_SEAL_FILE)
        self.boot_log_path = os.path.join(live_dir, BOOT_LOG_FILE)
        self.config, self.boot_alerts, self.system_name = dict(CONFIG_DEFAULTS), [], "live"
        self.live = True
        ok, message = self.create_account("guest", "guest")
        if not ok:
            self.leave_live_mode()
            return False, message
        self.hostname, self.cwd = self.system_name, self.home_root
        return True, ""

    def leave_live_mode(self):
        if not self.live:
            return
        live_dir = self.home_root
        saved, self._live_saved, self.live = self._live_saved, None, False
        self._clear_plugin_commands()
        self.current_user = None
        for k, v in saved.items():
            if k in ("config", "alerts", "system_name"):
                continue
            setattr(self, k, v)
        self.config, self.boot_alerts, self.system_name = saved["config"], saved["alerts"], saved["system_name"]
        self.users, self.admins = {}, []
        self._load_users()
        self._load_admins()
        self.hostname, self.cwd = self.system_name, self.home_root
        if os.path.basename(live_dir).startswith("terminalos-live-"):
            shutil.rmtree(live_dir, ignore_errors=True)

    def can_factory_reset(self):
        """Only the default administrator (or root) may wipe the installation."""
        user = self.current_user
        return bool(user) and not self.live and (user == "root" or user == self.default_admin())

    def factory_reset(self):
        """Move the whole home/ folder (accounts, files, seal) to home.backup-<time> next to it and start empty:
        the installer runs again at the next start. Nothing is deleted. Returns (ok, message_or_backup_path)."""
        if not self.can_factory_reset():
            return False, "only the default administrator can do that"
        with self._lock:
            stamp = f"{self.home_root}.backup-{time.strftime('%Y%m%d-%H%M%S')}"
            backup, n = stamp, 1
            while os.path.exists(backup):                    # never overwrite an earlier backup
                n += 1
                backup = f"{stamp}-{n}"
            who = self.current_user
            try:
                self._boot_log("factory-reset", f"by {who}; old data moved to {os.path.basename(backup)}")
                os.rename(self.home_root, backup)
                os.makedirs(self.home_root, mode=0o755)
            except OSError as e:
                return False, f"could not move the home folder: {e.strerror}"
            self.users, self.admins = {}, []
            self._failed_logins.clear()
            self.config, self.system_name, self.boot_alerts = dict(CONFIG_DEFAULTS), "terminal", []
            self.running = False                     # ends the shell loop: the session is over
        return True, backup

    def _cmd_market(self, args):
        """market [list | info <name> | install <name> | update | remove <name> | installed]  (the plugin library; see market.py)"""
        try:
            layer = _load_market_layer()
        except ImportError as e:
            print(f"market: not available ({e})")
            return
        layer.command(self, args)

    def _cmd_update(self, args):
        """update [check | install]  (see updater.py)"""
        try:
            layer = _load_updater_layer()
        except ImportError as e:
            print(f"update: not available ({e})")
            return
        layer.command(self, args)

    def _market_trusted(self, name, digest):
        """Is this an OFFICIAL library plugin installed here with exactly these bytes? (market.py keeps the record)"""
        try:
            return _load_market_layer().is_trusted(self, name, digest)
        except Exception:
            return False

    def _cmd_backup(self, args):
        """sysbackup create | list | info | restore | delete (administrators; see backup.py)"""
        try:
            layer = _load_backup_layer()
        except ImportError as e:
            print(f"sysbackup: not available ({e})")
            return
        layer.command(self, args)

    def _cmd_factory(self, args):
        """factory reset  (the default administrator): back up everything, then start from an empty system."""
        if not self.can_factory_reset():
            print("factory: only the default administrator can do that")
            return
        if self._automated_depth() > 0:
            print("factory: scripts, plugins and apps cannot reset the system")
            return
        if args != ["reset"]:
            print("usage: factory reset   (moves ALL accounts and files to a backup folder and runs the installer again)")
            return
        print("This moves EVERY account and file of this system to a backup folder next to it.")
        print("TerminalOS will then start from an empty system and ask you to install it again.")
        if not self._reauth():
            return
        if input("Type RESET (capital letters) to continue: ").strip() != "RESET":
            print("factory: cancelled")
            return
        ok, result = self.factory_reset()
        print("Done. Your old data is in: " + os.path.basename(result) if ok else f"factory: {result}")
        if ok:
            print("Logging out. TerminalOS starts the installer next.")

    def _recovery_menu(self):
        """Text bootloader: Boot Guard found something wrong. Look at it, or re-trust the files as an administrator."""
        while self.boot_alerts:
            print("\n=== RECOVERY ===")
            print("[c] continue to login   [s] Boot Guard status   [l] boot log   [r] re-seal (administrator)   [q] quit")
            try:
                choice = input("recovery> ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                print()
                return False
            if choice == "c":
                return True
            elif choice == "q":
                return False
            elif choice == "s":
                rows, sealed_at = self.boot_status()
                print(f"sealed: {sealed_at or 'not sealed'}")
                for name, state in rows:
                    print(f"  {name:<12} {state}")
            elif choice == "l":
                try:
                    with open(self.boot_log_path, "r", encoding="utf-8") as f:
                        print("\n".join(f.read().splitlines()[-30:]) or "(empty)")
                except OSError:
                    print("(the boot log is empty)")
            elif choice == "r":
                name = input("Administrator name: ").strip()
                pw = input("Password: ")
                ok, message = self.verify_password(name, pw)
                if not ok or not self.is_admin(name):
                    print(message if message and "Too many" in message else "Authentication failed.")
                elif self.boot_seal(name):
                    print("The current files are now the trusted baseline.")
                    return True
                else:
                    print("Could not write the seal.")
            else:
                print("Unknown option.")
        return True

    # ------------------------------------------------------- shared hosting (who / host / remote sessions)
    # ---------------------------------------------------------------- unused accounts (host_expire_days)
    def note_activity(self, name):
        """A real login happened: remember it (the modification time of home/.activity/<name>)."""
        if self.live or not self._valid_username(name) or name not in self.users:
            return
        try:
            folder = os.path.join(self.home_root, ACTIVITY_DIR)
            os.makedirs(folder, exist_ok=True)
            path = os.path.join(folder, name)
            with open(path, "a"):
                pass
            os.utime(path, None)
        except OSError:
            pass

    def expire_inactive_users(self, now=None):
        """Remove the accounts nobody has logged in to for host_expire_days days, so abandoned accounts do not keep
        one of the host's places (host_max_accounts). Never: administrators, the default administrator, an account
        with a connected session. An account with no record yet starts its time now (switching this on never removes
        anybody at once). The account's folder moves to home/.expired/ (host_expire_keep) or is deleted; its
        messages are deleted either way so a new person with the same name cannot read them.
        Returns the names removed."""
        days = int(self.config["host_expire_days"])
        if days <= 0 or self.live or self._guard_blocked:
            return []
        now = time.time() if now is None else now
        cutoff = now - days * 86400
        try:
            lock = self._accounts_txn()
            lock.__enter__()                               # re-reads .passwd and .admins: other processes change them
        except OSError:
            return []
        try:
            return self._expire_locked(now, cutoff)
        finally:
            lock.__exit__(None, None, None)

    def _expire_locked(self, now, cutoff):
        if not self.users:
            return []
        keep = set(self.admins) | {self.default_admin()} | {self.current_user}
        connected = set()
        try:
            data = self._read_host_sessions() or {}
            for s in (data.get("sessions") or [])[:500]:
                if isinstance(s, dict) and isinstance(s.get("user"), str):
                    connected.add(s["user"])
        except Exception:
            pass
        folder = os.path.join(self.home_root, ACTIVITY_DIR)
        gone = []
        for name in list(self.users):
            if name in keep or name in connected or not self._valid_username(name):
                continue
            path = os.path.join(folder, name)
            try:
                last = os.path.getmtime(path)
            except OSError:
                self.note_activity(name)                   # first time we see it: its clock starts now
                continue
            if last >= cutoff:
                continue
            gone.append(name)
        for name in gone:
            self.users.pop(name, None)
        if gone:
            self._save_users()
        for name in gone:
            home = self._user_home(name)
            try:
                if os.path.isdir(home) and not os.path.islink(home):
                    if self.config["host_expire_keep"]:
                        target = os.path.join(self.home_root, EXPIRED_DIR)
                        os.makedirs(target, exist_ok=True)
                        os.chmod(target, 0o700)
                        dest = os.path.join(target, "%s-%s" % (name, time.strftime("%Y%m%d-%H%M%S", time.localtime(now))))
                        shutil.move(home, dest)
                    else:
                        shutil.rmtree(home)
            except OSError:
                pass
            for p in (os.path.join(folder, name), os.path.join(self.home_root, ".chat", name + ".jsonl"),
                      os.path.join(self.home_root, ".chat", name + ".state.json")):
                try:
                    os.remove(p)
                except OSError:
                    pass
            self._boot_log("account expired", name)
        return gone

    def _read_host_sessions(self):
        """What the hosting server last wrote (None if no server is running)."""
        try:
            with open(os.path.join(self.home_root, HOST_SESSIONS_FILE), "r", encoding="utf-8") as f:
                data = json.load(f)
            pid = int(data.get("pid", 0))
            if pid <= 0:
                return None
            os.kill(pid, 0)                           # raises if the server process is gone
        except (OSError, ValueError, TypeError, AttributeError):
            return None
        return data if isinstance(data, dict) else None

    def online_users(self):
        """[(user, where, since)]: this computer's own session and everybody connected over the network."""
        rows = []
        data = self._read_host_sessions()
        if not self.remote and self.current_user:
            rows.append((self.current_user, "local", ""))
        if data:
            if self.remote and isinstance(data.get("local_user"), str) and data["local_user"]:
                rows.append((_clean_text(data["local_user"], 32), "local", ""))
            for sess in (data.get("sessions") or [])[:200]:
                if isinstance(sess, dict) and sess.get("user"):
                    rows.append((_clean_text(sess["user"], 32), _clean_text(sess.get("addr", "?"), 40),
                                 _clean_text(sess.get("since", ""), 20)))
        return rows

    def _cmd_who(self, args):
        rows = self.online_users()
        if not rows:
            print("Nobody is logged in.")
            return
        print(f"{'USER':<16} {'FROM':<24} SINCE")
        for user, where, since in rows:
            print(f"{user:<16} {where:<24} {since}")

    def _cmd_host(self, args):
        """host start|stop|status|kick|register|approve|...  (administrators): let people use this machine over the network."""
        try:
            layer = _load_host_layer()
        except ImportError as e:
            print(f"host: the hosting layer is not available: {e}")
            return
        layer.command(self, args)

    def _cmd_docs(self, args):
        """docs | docs <number> | docs <words>: read or search the user guide."""
        heads = docs_headings()
        if not heads:
            print("docs: the user guide is not installed next to the program")
            return
        if not args:
            for i, h in enumerate(heads, 1):
                print(f"{i:>3}  {_clean_text(h, 70)}")
            print("docs <number> shows a chapter, docs <words> searches the guide.")
            return
        if len(args) == 1 and args[0].isdigit():
            n = int(args[0])
            if not 1 <= n <= len(heads):
                print("docs: no such chapter number")
                return
            print("== " + _clean_text(heads[n - 1], 70) + " ==")
            for h, t in docs_sections():
                if h == heads[n - 1]:
                    print(t + "\n")
            return
        hits = docs_search(" ".join(args), 6)
        if not hits:
            print("docs: nothing found for that")
            return
        for h, t in hits:
            print("== " + _clean_text(h, 70) + " ==")
            print(t[:900] + (" ..." if len(t) > 900 else "") + "\n")

    def _cmd_doctor(self, args):
        """doctor: check this installation for the things that usually go wrong (administrators, at the keyboard)."""
        if self.remote or not self.can_administer():
            print("doctor: administrators only")
            return
        try:
            layer = _load_host_layer()
        except ImportError as e:
            print(f"doctor: the hosting layer is not available: {e}")
            return
        print("\n".join(layer.doctor_lines(self)))

    def host_name(self):
        """This host's name in messenger addresses (user@name): hosting.cf host_name, else the computer name."""
        name = self.config.get("host_name") or re.sub(r"[^a-z0-9-]+", "-", str(self.system_name).lower()).strip("-")[:32]
        return name or "terminalos"

    def chat_hostname(self):
        """The public domain name (or IP) other hosts use to verify this one in open messaging. Hidden everywhere in the
        system: only `config get chat_hostname` and Settings > Config show it. Empty = not set."""
        return str(self.config.get("chat_hostname") or "").lower()

    def is_own_host(self, host):
        """True when an address names THIS host (its host_name or its hidden chat_hostname)."""
        host = str(host or "").lower()
        return bool(host) and host in (self.host_name(), self.chat_hostname())

    def _cmd_chat(self, args):
        """chat | chat <user[@host]> | chat <user[@host]> <message> | chat block|unblock|blocked|hosts|status"""
        try:
            layer = _load_chat_layer()
        except ImportError as e:
            print(f"chat: the messenger is not available: {e}")
            return
        layer.command(self, args)

    def _update_notice(self):
        """Administrators hear once per session that the host's daily check found a newer version."""
        if self.current_user is None or self._is_root() or getattr(self, "_update_told", False) or not self.is_admin(self.current_user):
            return
        self._update_told = True
        try:
            with open(os.path.join(self.home_root, UPDATE_NOTICE_FILE), "r", encoding="utf-8") as f:
                data = json.load(f)
            version = str(data["version"])
            newer = _version_tuple(version) > _version_tuple(VERSION)
        except (OSError, ValueError, KeyError, TypeError):
            return
        if newer and not self.remote:
            print(f"[update] version {_clean_text(version, 12)} is available on GitHub: type  update")

    def _chat_notice(self):
        """Before a prompt: say once when new messages arrived (cheap: one stat of the user's message file)."""
        self._update_notice()
        if self.current_user is None or self._is_root():
            return
        try:
            path = os.path.join(self.home_root, ".chat", self.current_user + ".jsonl")
            stamp = os.stat(path).st_mtime_ns
        except (OSError, TypeError):
            return
        if stamp == self._chat_seen:
            return
        self._chat_seen = stamp
        try:
            count = _load_chat_layer().ChatStore(self).unread_total(self.current_user)
        except (ImportError, OSError, ValueError):
            return
        if count:
            print(f"[chat] {count} unread message{'s' if count != 1 else ''}: type  chat")

    def _ctl(self, event, **fields):
        """Remote session: tell the hosting server something (login, fail, logout, noecho)."""
        if self._ctl_fd is None:
            return
        try:
            os.write(self._ctl_fd, (json.dumps(dict(fields, event=event)) + "\n").encode("utf-8"))
        except OSError:
            pass

    def remote_session(self):
        """The whole life of one network connection: login, then the shell, then disconnect."""
        can_register = bool(self.config["host_register"]) and bool(self.users)   # the first account is never made remotely
        print("TerminalOS shared host")
        print("Log in with your user name" + (", or type 'new' to create an account" if can_register else "")
              + (", or 'guest' to look around" if self.config["host_guest"] else "") + ".")
        failures = 0
        while True:
            try:
                name = input("login: ").strip()
                if not name:
                    continue
                if name.lower() == "guest" and self.config["host_guest"]:
                    ok, who = self.start_guest()
                    if not ok:
                        print(who)
                        continue
                    print("Welcome, guest. You can look around (ls, cat, docs, help ...); nothing you do is kept.")
                    self._enter_user(who)
                    self._ctl("login", user=who)
                    try:
                        self.run_loop()
                    finally:
                        self._clear_plugin_commands()
                        self.current_user = None
                        self._ctl("logout")
                        self.end_guest(who)
                    print("Goodbye.")
                    return
                if name.lower() == "new" and can_register:
                    wanted = input("Choose a user name: ").strip()
                    secret = input("Password (8 or more characters): ")
                    if input("Repeat the password: ") != secret:
                        print("The passwords do not match.")
                        continue
                    ok, message = self.remote_register(wanted, secret)
                    print(message)
                    continue
                pw = input("Password: ")
            except (EOFError, KeyboardInterrupt):
                return
            if self._check_login(name, pw):
                self._enter_user(name)
                self._ctl("login", user=name)
                try:
                    self.run_loop()
                finally:
                    self._clear_plugin_commands()
                    self.current_user = None
                    self._ctl("logout")
                print("Goodbye.")
                return
            failures += 1
            self._ctl("fail", user=_clean_text(name, 32))
            if failures >= 3:
                print("Too many failed logins. Disconnecting.")
                return

    def remote_main(self):
        """Entry of `main.py --session` (started by the hosting server, never by hand): password prompts switch the
        client's echo off, and the session ends with the connection."""
        real_input = builtins.input

        def remote_input(prompt=""):
            quiet = "password" in str(prompt).lower()
            if quiet:
                self._ctl("noecho", on=True)
            try:
                return real_input(prompt)
            finally:
                if quiet:
                    self._ctl("noecho", on=False)
        builtins.input = remote_input
        try:
            self.remote_session()
        except (EOFError, KeyboardInterrupt, BrokenPipeError):
            pass
        return 0

    def _cmd_help(self, args):
        self._p("Available commands:")
        for name in sorted(self.commands.keys()):
            help_line = self.command_help.get(name)
            if help_line:
                self._p(f"  {name:<12} {self.t(help_line)}")
            else:
                self._p(f"  {name}")

        self._p()
        if self.remote:
            self._p("Remote session: you can work with your own files and the approved plugins.")
            self._p("  commands list|enable|disable|reset   choose which plugin commands you want")
            self._p("  pm flash <name> | pm list            load a plugin the administrator approved")
            self._p("  passwd                               change your password")
            self._p("  who                                  who is logged in")
            self._p("  logout / exit                        end the connection")
            return
        self._p("Usage notes:")
        self._p("  root <password> <ram_key>   elevate privileges")
        if self.is_admin(self.current_user):
            self._p("  root                        (administrators) log in as root with your own password")
        if self.can_administer():
            self._p("  admin list|grant|revoke     see / change who is an administrator")
            self._p("  rootpw status|set|reset     show / change / reset the root password")
            self._p("  boot status|log|seal        Boot Guard: check / log / re-trust the boot files")
            self._p("  config list|get|set         settings in config.cf (a change needs 'boot seal' to take effect)")
            self._p("  host start|stop|status|kick|approve ...   shared hosting: let people connect over the network")
        self._p("  login <user> [password]     switch user")
        self._p("  passwd [user]               change your password (administrators: reset another user's)")
        if self.is_admin(self.current_user) and not self._is_root():
            self._p("  sudo <command...>           (administrators) run ONE command as root; asks your password")
        self._p("  rename [user] <newname>     change your user name (administrators: another user's)")
        self._p("  write <file> <text...>      write text to a file")
        self._p("  run <script.py>             execute a Python script (NOT a security sandbox:")
        self._p("                              full host access; 'pm flash' in a script asks you first)")
        self._p("  sandbox                     drop into a Python REPL (same warning as 'run')")
        self._p("  edit <file>                 open a file in a text editor")
        self._p("  pip install|uninstall|list|show|freeze [...]   manage packages "
              "in YOUR isolated venv")
        self._p("  surf [url]                  text browser; built-in pages and localhost:8080")
        self._p("                              are fetched live, other names use mock pages")
        self._p("  pm flash <plugin.py>        load a student plugin that can register new")
        self._p("                              commands via register_command(name, handler, help_text)")
        self._p("                              (interactive sessions only, not from 'run')")
        self._p("  commands list|enable|disable|reset   choose which plugin commands you want (also Settings > Commands)")
        self._p("  who                         who is logged in (here and over the network)")
        self._p("  pm <flash|list|status|pin|unpin|remove|restore|audit>   Plugin Manager")
        self._p("                              pinned plugins auto-restore on YOUR next login")
        self._p("  gui [--windowed] [--light]  open the desktop (gui.py) on top of this session")
        if self.can_factory_reset():
            self._p("  factory reset               (default administrator) back up everything and start from an empty system")
        self._p("  clear                       clear the terminal screen")
        if self._is_root():
            self._p("  usermod <user> --reset-password | --delete   (root only)")
            self._p("  sysstat                                       (root only)")
            self._p("  purge <user>                                  (root only)")
            self._p("  surf --audit <user>                           (root only)")
        if self.flashed_plugins:
            self._p()
            self._p("Flashed plugins this session: " + ", ".join(self.flashed_plugins))

    # ---- language (v1.05) ----
    def user_language(self, name=None):
        """'en' or 'ru': the user's own choice (home/<user>/.language), else config.cf `language`."""
        name = self.current_user if name is None else name
        default = self.config.get("language", "en")
        cache = self.__dict__.setdefault("_lang_cache", {})
        if not name or not self._valid_username(name):
            return default
        if name in cache:
            return cache[name] or default
        try:
            with open(os.path.join(self._user_home(name), ".language"), "r", encoding="utf-8") as f:
                value = f.read(8).strip()
        except OSError:
            value = ""
        cache[name] = value if value in LANGUAGES else ""
        return cache[name] or default

    @property
    def lang(self):
        try:
            return self.user_language()
        except Exception:
            return "en"

    def t(self, text):
        """Translate one message into this user's language (English stays as it is)."""
        return tr(text, self.lang)

    def _p(self, text="", **kw):
        print(self.t(text), **kw)

    def set_user_language(self, name, value):
        """value: 'en' | 'ru' | 'default' (forget the choice). (ok, message)."""
        if not self._valid_username(name) or name not in self.users and name != self.current_user:
            return False, "no such user"
        path = os.path.join(self._user_home(name), ".language")
        try:
            if value == "default":
                if os.path.isfile(path):
                    os.remove(path)
            elif value in LANGUAGES:
                tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    f.write(value + "\n")
                os.replace(tmp, path)
            else:
                return False, "usage: lang [en|ru|default]"
        except OSError as e:
            return False, f"could not save: {e.strerror}"
        self.__dict__.setdefault("_lang_cache", {}).pop(name, None)
        return True, ""

    def _cmd_lang(self, args):
        if not args:
            print(self.t("Language: ") + f"{LANGUAGES[self.lang]} ({self.lang})")
            print(self.t("Languages: en (English), ru (Русский)"))
            return
        if self.current_user is None:
            print("usage: lang [en|ru|default]")
            return
        choice = args[0].lower()
        ok, msg = self.set_user_language(self.current_user, choice)
        if not ok:
            print(self.t(msg))
        elif choice == "ru":
            print("Язык: русский.")
        elif choice == "en":
            print("Language set to English.")
        else:
            print(self.t("Language: ") + f"{LANGUAGES[self.lang]} ({self.lang})")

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
        text = " ".join(args[1:]).replace("\\n", "\n")
        try:
            old = os.path.getsize(target) if os.path.isfile(target) else 0
        except OSError:
            old = 0
        if not self._write_allowed(target, len(text.encode("utf-8")) - old, "write"):
            return
        self.nas_keep_version(target)
        try:
            with open(target, "w", encoding="utf-8") as f:
                f.write(text)
        except OSError as e:
            print(f"write: {e.strerror}")

    def _cmd_rm(self, args):
        if len(args) < 1:
            print("usage: rm <file>")
            return
        target = self._resolve(args[0])
        if target is None:
            return
        if self.nas_trash(target):
            print("Moved to the Trash (trash restore <id> brings it back).")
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
        if not self._valid_username(name) or name not in self.users:
            print("login: unknown user")
            return
        if self._is_root():
            self._enter_user(name)
            print(f"[root] switched to {name}")
            return
        pw = args[1] if len(args) >= 2 else input("Password: ")
        if self._check_login(name, pw):
            self._enter_user(name)

    def _cmd_logout(self, args):
        self.current_user = None
        self.running = False

    def _cmd_root(self, args):
        if len(args) == 0:
            # Administrators can become root with their OWN password (no RAM key needed).
            if self._is_root():
                print("root: you are already root.")
                return
            if self.current_user is None or not self.is_admin(self.current_user):
                print("root: permission denied (administrators only; others can use "
                      "'root <password> <ram_key>').")
                return
            if not self._reauth(f"Password for {self.current_user}: "):
                return
            self._become_root()
            print("Privilege elevation granted (administrator).")
            return
        if len(args) != 2:
            print("usage: root                       (administrators: log in as root)")
            print("       root <password> <ram_key>")
            return

        gate1 = self._root_password_ok(args[0])
        gate2 = hmac.compare_digest(args[1], self.__ram_key)
        if gate1 and gate2:
            self._become_root()
            print("Privilege elevation granted.")
        else:
            print("root: authentication failure.")

    def _cmd_admin(self, args):
        """admin list | admin grant <user> | admin revoke <user>   (administrators and root)"""
        if not self.can_administer():
            print("admin: permission denied (administrators only)")
            return
        sub = args[0] if args else "list"
        if sub == "list":
            default = self.default_admin()
            print("Users:")
            for name in sorted(self.users):
                role = ("default administrator" if name == default
                        else "administrator" if self.is_admin(name) else "standard")
                print(f"  {name:<20} {role}")
            return
        if sub in ("grant", "revoke") and len(args) == 2:
            if not self._reauth():
                return
            ok, message = (self.grant_admin if sub == "grant" else self.revoke_admin)(args[1])
            print(f"admin: {message}")
            return
        print("usage: admin list | admin grant <user> | admin revoke <user>")

    def _cmd_rootpw(self, args):
        """rootpw status | rootpw set [new_password] | rootpw reset   (administrators and root)"""
        if not self.can_administer():
            print("rootpw: permission denied (administrators only)")
            return
        sub = args[0] if args else "status"
        if sub == "status":
            print("root password: " + ("custom (set by an administrator)" if self.root_password_is_custom()
                                       else "built-in default"))
            return
        if sub == "set" and len(args) <= 2:
            if not self._reauth():
                return
            new_pw = args[1] if len(args) == 2 else input("New root password: ")
            ok, message = self.set_root_password(new_pw)
            print(f"rootpw: {message}")
            return
        if sub == "reset" and len(args) == 1:
            if not self._reauth():
                return
            ok, message = self.reset_root_password()
            print(f"rootpw: {message}")
            return
        print("usage: rootpw status | rootpw set [new_password] | rootpw reset")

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
            if first == "gui":
                return ("run: 'gui' is not permitted inside scripts executed via 'run' "
                        "(it is reserved for interactive sessions).\n")
            # plugin commands and `pm` are allowed; `pm flash` & co. ask the person at the keyboard
            return self.execute_automated(line, capture=True)

        custom_globals = {
            "execute_command": _restricted_execute_for_run,
            "request_gui": self._make_request_gui(os.path.basename(target)),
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
                # restricted mode: no ':!shell' escapes or opening other files
                subprocess.run([editor] + EDITOR_RESTRICTED_FLAGS.get(editor, []) + [target])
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

        body = "\n".join(buffer_lines) + ("\n" if buffer_lines else "")
        old_size = os.path.getsize(target) if os.path.isfile(target) else 0
        if not self._write_allowed(target, len(body.encode("utf-8")) - old_size, "edit"):
            return
        try:
            with open(target, "w", encoding="utf-8") as f:
                f.write(body)
        except OSError as e:
            print(f"edit: {e.strerror}")
            return
        print(f"Saved {len(buffer_lines)} line(s) to {target}.")

    def _cmd_pip(self, args):
        if self.live:
            print("pip: not available in a live session (nothing is installed on this computer)")
            return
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
        allowed_flags = PIP_ALLOWED_FLAGS[sub]
        for token in rest:
            if token.startswith("-"):
                if token not in allowed_flags:
                    print(f"pip: option '{token}' is not permitted. "
                          f"Allowed for '{sub}': {', '.join(sorted(allowed_flags))}")
                    return
            elif sub not in PIP_TAKES_PACKAGES:
                print(f"pip: '{sub}' takes no arguments other than its options.")
                return
            elif (not PIP_PACKAGE_SPEC.match(token)
                  or token.lower().endswith(PIP_ARCHIVE_SUFFIXES)):
                print(f"pip: '{token}' is not a plain package name "
                      f"(paths, URLs and archive files are not permitted).")
                return
        cmd = [pip_bin, sub] + rest

        try:
            result = subprocess.run(cmd, capture_output=True, text=True,
                                    cwd=self._user_home(venv_user))
            if result.stdout:
                print(result.stdout, end="")
            if result.stderr:
                print(result.stderr, end="")
        except OSError as e:
            print(f"pip: failed to run: {e}")

    # ---------------------------------------------------------- root-only ops

    # ---- names and passwords: everyone for their own account, administrators for others
    def may_manage_account(self, target):
        """May the logged-in user change this account's name / password? Everyone: their own account.
        Root: any account. Administrators: standard users; another administrator only for the default
        administrator (so two equal admins cannot take each other over), and the default administrator's
        account only by themselves or root."""
        actor = self.current_user
        if target not in self.users or actor is None:
            return False
        if actor == target or self._is_root():
            return True
        if not self.is_admin(actor):
            return False
        if target == self.default_admin():
            return False
        if self.is_admin(target):
            return actor == self.default_admin()
        return True

    def set_password(self, target, new_password):
        """Returns (ok, message). The caller has already checked rights and re-asked the caller's password."""
        if not self.may_manage_account(target):
            return False, "permission denied"
        if not new_password:
            return False, "the password cannot be empty"
        try:
            with self._accounts_txn():
                if target not in self.users:
                    return False, "no such account"
                self.users[target] = self._make_hash(new_password)
                self._failed_logins.pop(target, None)
                self._save_users()
        except OSError as e:
            return False, f"could not read the account files: {e.strerror}"
        return True, ""

    def rename_user(self, target, new_name):
        """Returns (ok, message). The account, its home folder (all files, plugins, desktop settings) and its
        administrator entry move to the new name. The caller has already checked rights and re-asked the
        caller's password."""
        if not self.may_manage_account(target):
            return False, "permission denied"
        if target == "root":
            return False, "the root account cannot be renamed"
        if not self._new_username_ok(new_name) or new_name.lower() == "root":
            return False, f"invalid username (lowercase ASCII letters and digits only, max {MAX_USERNAME_LEN})"
        if new_name == target:
            return False, "that is already the name"
        if any(new_name.lower() == other.lower() for other in self.users if other != target):
            return False, "that name is already taken"
        old_home, new_home = self._user_home(target), self._user_home(new_name)
        same_folder = os.path.normcase(old_home).lower() == os.path.normcase(new_home).lower()
        if os.path.exists(new_home) and not same_folder:
            return False, "a folder with that name already exists in home"
        try:
            txn = self._accounts_txn()
            txn.__enter__()
        except OSError as e:
            return False, f"could not read the account files: {e.strerror}"
        try:
            moved = False
            if target not in self.users or any(new_name.lower() == other.lower() for other in self.users if other != target):
                return False, "the account list changed meanwhile; nothing renamed"
            try:
                if os.path.isdir(old_home):
                    os.rename(old_home, new_home)
                    moved = True
                self.users = {(new_name if n == target else n): h for n, h in self.users.items()}
                self.admins = [new_name if n == target else n for n in self.admins]
                if target in self._failed_logins:
                    self._failed_logins[new_name] = self._failed_logins.pop(target)
                self._save_users()
                self._save_admins()
            except OSError as e:
                if moved:
                    try:
                        os.rename(new_home, old_home)
                    except OSError:
                        pass
                self.users = {(target if n == new_name else n): h for n, h in self.users.items()}
                self.admins = [target if n == new_name else n for n in self.admins]
                return False, f"could not rename: {e.strerror}"
            if self.current_user == target:
                self.current_user = new_name
                if self.cwd == old_home or self.cwd.startswith(old_home + os.sep):
                    self.cwd = new_home + self.cwd[len(old_home):]
        finally:
            txn.__exit__(None, None, None)
        return True, ""

    def _password_twice(self, who):
        pw = input(f"New password{' for ' + who if who != self.current_user else ''}: ")
        if not pw:
            print("passwd: the password cannot be empty.")
            return None
        if input("Repeat the new password: ") != pw:
            print("passwd: the passwords do not match; nothing changed.")
            return None
        return pw

    def _cmd_passwd(self, args):
        """passwd            change your own password
        passwd <user>      reset another account's password (administrators; asks for YOUR password first)"""
        if self.current_user is None:
            print("passwd: you must be logged in.")
            return
        target = args[0] if args else self.current_user
        if len(args) > 1:
            print("usage: passwd [user]")
            return
        if target == "root":
            print("passwd: the root password is changed with 'rootpw' (administrators).")
            return
        if not self._valid_username(target) or target not in self.users:
            print(f"passwd: no such user '{target}'" if self.can_administer() or target == self.current_user
                  else "passwd: permission denied")
            return
        if not self.may_manage_account(target):
            print("passwd: permission denied")
            return
        if not self._reauth("Your current password: "):
            return
        pw = self._password_twice(target)
        if pw is None:
            return
        ok, message = self.set_password(target, pw)
        print(f"passwd: password changed for '{target}'." if ok else f"passwd: {message}")

    def _cmd_rename(self, args):
        """rename <newname>          change your own user name
        rename <user> <newname>    change another account's name (administrators)"""
        if self.current_user is None:
            print("rename: you must be logged in.")
            return
        if len(args) == 1:
            target, new = self.current_user, args[0]
        elif len(args) == 2:
            target, new = args
        else:
            print("usage: rename [user] <newname>")
            return
        if target == "root" or target not in self.users or not self.may_manage_account(target):
            print("rename: permission denied" if target in self.users or target == "root" else f"rename: no such user '{target}'")
            return
        if not self._reauth("Your current password: "):
            return
        ok, message = self.rename_user(target, new)
        print(f"rename: '{target}' is now '{new}'." if ok else f"rename: {message}")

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
        if not self._valid_username(target_user) or target_user not in self.users:
            print(f"usermod: no such user '{target_user}'")
            return

        if action == "--reset-password":
            new_pw = args[2] if len(args) >= 3 else input(f"New password for {target_user}: ")
            if not new_pw:
                print("usermod: password cannot be empty.")
                return
            try:
                with self._accounts_txn():
                    if target_user not in self.users:
                        print(f"usermod: no such user '{target_user}'")
                        return
                    self.users[target_user] = self._make_hash(new_pw)
                    self._failed_logins.pop(target_user, None)
                    self._save_users()
            except OSError as e:
                print(f"usermod: could not read the account files: {e.strerror}")
                return
            print(f"usermod: password reset for '{target_user}'.")
        elif action == "--delete":
            try:
                with self._accounts_txn():
                    self.users.pop(target_user, None)
                    self._save_users()
                    self._forget_admin(target_user)
            except OSError as e:
                print(f"usermod: could not read the account files: {e.strerror}")
                return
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
        print(f"text_fetch_address:    localhost:{TEXT_BROWSER_PORT}")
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
        if not self._valid_username(target_user):
            print("purge: invalid username.")
            return

        target_home = self._user_home(target_user)
        if not os.path.isdir(target_home):
            print(f"purge: no home directory found for '{target_user}'")
            return

        confirm = input(f"Type the username again to confirm purging '{target_home}': ").strip()
        if confirm != target_user:
            print("purge: confirmation mismatch, aborted.")
            return

        if os.path.islink(target_home):
            print("purge: refusing to purge a symbolic link.")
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
        page_key = self._strip_control(page_key).replace("\t", " ").replace("\n", " ")[:300]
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
    def _local_url(address):
        """Text mode (`surf`): return a safe http(s) URL for the ONE allowed live address,
        localhost:8080 (also spelled 127.0.0.1:8080), else None. The host is taken from a real
        URL parser (not string splitting); user:pass@ tricks, odd schemes and every other
        port are refused."""
        if not isinstance(address, str) or not address or any(c in address for c in " \t\r\n\\"):
            return None
        candidate = address if "://" in address else "http://" + address
        try:
            parts = urlsplit(candidate)
            parts.port                                  # raises ValueError on a bad port
        except ValueError:
            return None
        if parts.scheme not in ("http", "https"):
            return None
        if parts.username is not None or parts.password is not None:
            return None
        if (parts.hostname or "").lower() not in ALLOWED_HOSTS:
            return None
        if parts.port != TEXT_BROWSER_PORT:
            return None
        return candidate

    @staticmethod
    def _web_url(address):
        """Desktop Browser app: return a safe http(s) URL for ANY site, else None.
        Only http and https are ever opened (no file:, ftp:, javascript:, data: ...), the host comes
        from a real URL parser, and user:pass@ tricks, spaces and bad ports are refused. A name
        without a scheme gets https:// (http:// for localhost and bare IP addresses)."""
        if not isinstance(address, str):
            return None
        address = address.strip()
        if not address or len(address) > 2000 or any(c in address for c in " \t\r\n\\") \
                or any(ord(c) < 32 or ord(c) == 127 for c in address):
            return None
        if "://" in address:
            candidate = address
        else:
            host = address.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
            if host.startswith("[") or host.count(":") == 1:
                host = re.sub(r":\d*$", "", host)
            local = host.lower() in ALLOWED_HOSTS or re.fullmatch(r"[0-9.]+|\[[0-9a-fA-F:.]+\]", host) is not None
            candidate = ("http://" if local else "https://") + address
        try:
            parts = urlsplit(candidate)
            parts.port                                  # raises ValueError on a bad port
        except ValueError:
            return None
        if parts.scheme not in ("http", "https"):
            return None
        if parts.username is not None or parts.password is not None:
            return None
        host = parts.hostname or ""
        if not host or (host not in ALLOWED_HOSTS and "." not in host and ":" not in host):
            return None                                 # needs a real domain name (or localhost / an IP)
        return candidate

    @staticmethod
    def _is_local_address(address):
        return Terminal._local_url(address) is not None

    def _fetch_local_page(self, address):
        """Prints the failure reason (used by `surf`). Returns (title, text, links, status) or None."""
        result, error = self._fetch_local_page_ex(address)
        if error:
            print(error)
        return result

    def _fetch_local_page_ex(self, address):
        """Text mode (`surf`) and quiet callers. Returns ((title, text, links, status), None)
        or (None, error_message). Only localhost:8080 is ever fetched."""
        result, error = self._fetch_page(address, web=False)
        return (result[:4] if result else None), error

    def _fetch_web_page_ex(self, address):
        """Desktop Browser app: any http(s) site. Returns ((title, text, links, status, final_url), None)
        or (None, error_message). Runs on a helper thread (it can take seconds)."""
        return self._fetch_page(address, web=True)

    @staticmethod
    def _is_private_host(host):
        """True for this machine and private networks (localhost, loopback / private / link-local IP literals,
        .local and .internal names). A public page may not make the browser fetch stylesheets from there."""
        host = (host or "").lower().strip("[]")
        if host == "localhost" or host.endswith((".localhost", ".local", ".internal", ".lan")):
            return True
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        return ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified

    def _open_url(self, address, web, kind="page"):
        """Download ONE address (text only). Returns ((text, content_type, status, final_url), None) or
        (None, error_message). kind "css" is for stylesheets: shorter timeout and a smaller limit."""
        shown = self._strip_control(address)[:200]
        if web:
            url, who = self._web_url(address), "browser"
            if url is None:
                return None, (f"browser: '{shown}' is not a valid web address. "
                              f"Only http:// and https:// sites can be opened.")
            allowed, timeout, limit = Terminal._web_url, WEB_TIMEOUT_SECONDS, WEB_MAX_BYTES
            host = (urlsplit(url).hostname or "").lower()
            try:
                loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
            except ValueError:
                loopback = False
            # the system / environment proxy settings apply on the real web, never to this machine itself
            handlers = [urllib.request.ProxyHandler({})] if loopback else []
        else:
            url, who = self._local_url(address), "surf"
            if url is None:
                return None, (f"surf: '{shown}' is not a permitted address. "
                              f"In the text browser only localhost:{TEXT_BROWSER_PORT} can be fetched; "
                              f"other names must be built-in pages (the desktop Browser app opens any site).")
            allowed, timeout, limit = Terminal._local_url, FETCH_TIMEOUT_SECONDS, 200_000
            handlers = [urllib.request.ProxyHandler({})]
        if kind == "css":
            timeout, limit = min(timeout, 6), 300_000

        class _CheckedRedirects(urllib.request.HTTPRedirectHandler):
            # a redirect may only go where a direct visit could go (never file:, ftp:, ...; in text mode
            # never away from localhost:8080)
            def redirect_request(handler, req, fp, code, msg, headers, newurl):
                if allowed(newurl) is None:
                    raise urllib.error.URLError("redirect to a not permitted address was blocked")
                return super().redirect_request(req, fp, code, msg, headers, newurl)

        opener = urllib.request.build_opener(*handlers, _CheckedRedirects)
        accept = "text/css,*/*;q=0.1" if kind == "css" else "text/html,text/plain;q=0.9,*/*;q=0.1"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "TermNet-" + who + "/1.0", "Accept": accept})
            with opener.open(req, timeout=timeout) as resp:
                raw_bytes = resp.read(limit)
                content_type = resp.headers.get("Content-Type", "")
                charset = resp.headers.get_content_charset() or "utf-8"
                status = resp.status
                final_url = resp.geturl()
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308):      # urllib itself refuses redirects to non-http(s) schemes
                return None, f"{who}: redirect to a not permitted address was blocked (HTTP {e.code} from '{shown}')."
            return None, f"{who}: server responded with HTTP {e.code} for '{shown}'."
        except urllib.error.URLError as e:
            return None, f"{who}: could not reach '{shown}': {e.reason}"
        except (TimeoutError, OSError, ValueError) as e:
            return None, f"{who}: connection to '{shown}' failed or timed out: {e}"

        ctype = content_type.split(";")[0].strip().lower()
        if ctype and not (ctype.startswith("text/") or ctype.endswith(("json", "xml", "javascript"))):
            return None, f"{who}: this page is '{self._strip_control(ctype)[:60]}', not text, so it cannot be shown here."
        try:
            body = raw_bytes.decode(charset, errors="replace")
        except (LookupError, ValueError):
            body = raw_bytes.decode("utf-8", errors="replace")
        return (body, content_type, status, final_url), None

    def _fetch_web_resource(self, address, kind="page"):
        """Desktop Browser: the raw text of a page (kind "page") or of a stylesheet (kind "css") from any
        http(s) address, under the same rules as _fetch_web_page_ex. Never loads images, fonts or scripts."""
        return self._open_url(address, True, kind)

    def _fetch_page(self, address, web):
        raw, error = self._open_url(address, web)
        if error:
            return None, error
        body, content_type, status, final_url = raw
        if "html" in content_type.lower() or body.lstrip().startswith("<"):
            parser = _TextPageExtractor()
            try:
                parser.feed(body)
            except Exception:
                pass
            title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
            title = re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else address
            text = parser.get_text()
            links = parser.links
        else:
            title = address
            text = body.strip()
            links = []
        return (title or address, text, links, status, final_url), None

    def _render_fetched_page(self, address, title, text, links, status):
        # fetched content is untrusted: strip terminal control characters
        s = self._strip_control
        address, title, text = s(address), s(title), s(text)
        links = [(s(label), s(href)) for label, href in links]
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
            if not self._valid_username(target_user):
                print("surf --audit: invalid username.")
                return
            hist_path = self._browser_history_path(target_user)
            if not os.path.exists(hist_path):
                print(f"surf --audit: no browser history found for '{target_user}'")
                return
            try:
                with open(hist_path, "r", encoding="utf-8") as f:
                    content = f.read()
                print(f"=== Browser history for '{target_user}' ===")
                print(self._strip_control(content), end="")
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
        print(f"Text mode fetches only localhost:{TEXT_BROWSER_PORT} live (plain text with numbered links); "
              "the desktop Browser app can open any web site.")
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
                          f"or use localhost:{TEXT_BROWSER_PORT}.")
            else:
                print(f"surf: unknown command '{action}'. Use goto/back/exit.")

        print("Exited TermNet browser, back to shell.")

    # ------------------------------------------------------------------ gui

    def _cmd_gui(self, args):
        """gui [--windowed] [--light]: open the desktop (gui.py) ON TOP of this very session.
        The desktop is a layer over this Terminal, not a second program: same user, same plugins."""
        if self.current_user is None:
            print("gui: you must be logged in.")
            return
        flags = [a.lower() for a in args]
        if any(f not in ("--windowed", "--light") for f in flags):
            print("usage: gui [--windowed] [--light]")
            return
        self._open_desktop(flags)

    def _open_desktop(self, flags=(), launch=None):
        if threading.current_thread() is not threading.main_thread():
            print("gui: it can only be started from the interactive text terminal.")
            return
        try:
            gui = _load_desktop_layer()
        except ImportError as e:
            print(f"gui: the desktop is not available: {e}")
            return
        print("gui: opening the desktop on this session (closing it brings you back here)...")
        try:
            gui.run_desktop(self, windowed="--windowed" in flags or not self.config["fullscreen"],
                            light="--light" in flags or self.config["default_theme"] == "light",
                            session=True, launch=launch)
        except Exception as e:           # no screen, Tk failure ...
            print(f"gui: could not open the desktop: {type(e).__name__}: {e}")
            return
        if self.current_user is not None:
            print("gui: back in the text terminal.")

    def _make_request_gui(self, label):
        """Returns the request_gui() given to plugins and `run` scripts.

            request_gui(reason="", launch=None) -> bool

        A plugin that needs the desktop (GUI mode) asks the PERSON at the keyboard; it can never open the
        desktop by itself. True = the desktop is open, or the person said yes and it opens as soon as the
        current command returns. False = no (not asked again this session) or the desktop is unavailable.
        launch: the name of one of the plugin's own apps to open first."""
        label = _clean_text(label, 40) or "a plugin"
        if self.remote:
            return lambda *a, **k: False

        def request_gui(reason="", launch=None):
            if not (isinstance(launch, str) and launch in self.gui_apps):
                launch = None
            if self.desktop_active:                        # already on the desktop: nothing to ask
                if launch and self.on_launch_app is not None:
                    self.on_launch_app(launch)
                return True
            if self.current_user is None:
                return False
            if self._gui_request is not None:              # the person already said yes this command
                self._gui_request["launch"] = launch or self._gui_request["launch"]
                return True
            if label in self._gui_refused:
                return False
            if threading.current_thread() is not threading.main_thread():
                print(f"{label}: GUI mode can only be requested from the text terminal.")
                return False
            try:
                _load_desktop_layer()
            except ImportError as e:
                print(f"{label}: wanted the desktop, but it is not available: {e}")
                return False
            why = _clean_text(reason, 100)
            answer = self._plugin_manager._ask_human_confirmation(
                f"[GUI REQUEST] The plugin '{label}' needs the desktop (GUI mode)"
                + (f' and says: "{why}"' if why else "") + ". Open it now? (y/n): ")
            if not answer:
                self._gui_refused.add(label)
                print(f"\n{label}: GUI mode declined; it will not ask again this session.")
                return False
            self._gui_request = {"launch": launch}
            return True
        return request_gui

    def _open_pending_gui(self):
        request, self._gui_request = self._gui_request, None
        self._open_desktop([], launch=request["launch"])

    # ---------------------------------------------------------------- clear

    def _cmd_clear(self, args):
        if self.remote:
            # a visitor's stdout is a socket / the web protocol, never a console: send the escape code, run no program
            sys.stdout.write("\x1b[2J\x1b[H")
            sys.stdout.flush()
        elif os.name == "nt":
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
            if handler is None and self.remote and cmd in REMOTE_BLOCKED:
                print(f"{cmd}: not available in a remote session (use the computer itself for that)")
            elif handler is None:
                print(f"{cmd}: command not found")
            else:
                try:
                    handler(args)
                except (EOFError, KeyboardInterrupt, SystemExit):
                    raise                      # end of input / Ctrl-C / exit: the shell loop handles these
                except Exception as e:         # a buggy plugin command must not kill the shell (or freeze the desktop)
                    print(f"{cmd}: command failed: {type(e).__name__}: {e}")

        if capture:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                _do()
            return buf.getvalue()
        else:
            _do()
            return None

    def _automated_depth(self):
        return getattr(self._ctx, "depth", 0)

    def execute_automated(self, line, capture=False):
        """Run a command on behalf of a script, a plugin or a GUI app. Same as execute_command, but the
        command is marked as automated, so `pm flash` and friends ask the person at the keyboard."""
        self._ctx.depth = self._automated_depth() + 1
        try:
            return self.execute_command(line, capture=capture)
        finally:
            self._ctx.depth -= 1

    def run_loop(self):
        self.running = True
        while self.running:
            if self._gui_request is not None:      # a plugin asked for GUI mode and the user agreed
                self._open_pending_gui()
                continue
            self._chat_notice()
            try:
                line = input(self.prompt())
            except (EOFError, KeyboardInterrupt):
                print()
                break
            self.execute_command(line)

    def _first_run(self):
        """A system nobody installed yet: the installer (or 'try it'). Returns False if the person quit."""
        try:
            result = _load_installer_layer().run_text(self)
        except ImportError as e:
            print(f"[the installer is not available ({e}); create the first account with [u] below]")
            return True
        if result == "quit":
            print("Shutting down.")
            return False
        return True

    def boot_sequence(self):
        if not self.users and not self.live and not self._first_run():
            return
        for alert in self.boot_alerts:
            self._p(f"[boot guard] WARNING: {alert}")
        if self.boot_alerts and not self._recovery_menu():
            self._p("Shutting down.")
            return
        while True:
            if not self.users and not self.live and not self._first_run():     # e.g. right after a factory reset
                return
            self._p("\n=== TERMINAL OS BOOTLOADER ===")
            self._p("[l] login   [u] new user   [q] quit")
            try:
                choice = input(self.t("boot> ")).strip().lower()
            except (EOFError, KeyboardInterrupt):
                self._p()
                break
            if choice == "l":
                if self.authenticate():
                    self.run_loop()
                    self._clear_plugin_commands()
                    self.current_user = None
                    self.hostname = self.system_name
                    self.cwd = self.home_root
            elif choice == "u":
                self.register()
            elif choice == "q":
                self._p("Shutting down.")
                break
            else:
                self._p("Unknown option.")


def _load_installer_layer():
    """Import installer.py (the installer layer) from next to this file. Raises ImportError with a reason."""
    here = os.path.dirname(os.path.abspath(__file__))
    if not os.path.isfile(os.path.join(here, "installer.py")):
        raise ImportError("installer.py was not found next to main.py")
    if here not in sys.path:
        sys.path.insert(0, here)
    import importlib
    return importlib.import_module("installer")


def _load_host_layer():
    """Import host.py (the shared-hosting layer) from next to this file. Raises ImportError with a reason."""
    here = os.path.dirname(os.path.abspath(__file__))
    if not os.path.isfile(os.path.join(here, "host.py")):
        raise ImportError("host.py was not found next to main.py")
    if here not in sys.path:
        sys.path.insert(0, here)
    import importlib
    return importlib.import_module("host")


def _load_sandbox_layer():
    """Import sandbox.py (the plugin sandbox) from next to this file. Raises ImportError with a reason."""
    here = os.path.dirname(os.path.abspath(__file__))
    if not os.path.isfile(os.path.join(here, "sandbox.py")):
        raise ImportError("sandbox.py was not found next to main.py")
    if here not in sys.path:
        sys.path.insert(0, here)
    import importlib
    return importlib.import_module("sandbox")


def _load_updater_layer():
    """Import updater.py (`update`) from next to this file. Raises ImportError with a reason."""
    here = os.path.dirname(os.path.abspath(__file__))
    if not os.path.isfile(os.path.join(here, "updater.py")):
        raise ImportError("updater.py was not found next to main.py")
    if here not in sys.path:
        sys.path.insert(0, here)
    import importlib
    return importlib.import_module("updater")


def _load_market_layer():
    """Import market.py (the plugin marketplace) from next to this file. Raises ImportError with a reason."""
    here = os.path.dirname(os.path.abspath(__file__))
    if not os.path.isfile(os.path.join(here, "market.py")):
        raise ImportError("market.py was not found next to main.py")
    if here not in sys.path:
        sys.path.insert(0, here)
    import importlib
    return importlib.import_module("market")


def _load_backup_layer():
    """Import backup.py (backups and restore) from next to this file. Raises ImportError with a reason."""
    here = os.path.dirname(os.path.abspath(__file__))
    if not os.path.isfile(os.path.join(here, "backup.py")):
        raise ImportError("backup.py was not found next to main.py")
    if here not in sys.path:
        sys.path.insert(0, here)
    import importlib
    return importlib.import_module("backup")


def _load_chat_layer():
    """Import chat.py (the messenger) from next to this file. Raises ImportError with a reason."""
    here = os.path.dirname(os.path.abspath(__file__))
    if not os.path.isfile(os.path.join(here, "chat.py")):
        raise ImportError("chat.py was not found next to main.py")
    if here not in sys.path:
        sys.path.insert(0, here)
    import importlib
    return importlib.import_module("chat")


def _load_webtk_layer():
    """Import webtk.py (the Tk stand-in for plugin apps in the browser desktop) from next to this file."""
    here = os.path.dirname(os.path.abspath(__file__))
    if not os.path.isfile(os.path.join(here, "webtk.py")):
        raise ImportError("webtk.py was not found next to main.py")
    if here not in sys.path:
        sys.path.insert(0, here)
    import importlib
    return importlib.import_module("webtk")


def _load_webdesk_layer():
    """Import webdesk.py (the browser desktop of the shared host) from next to this file. Raises ImportError."""
    here = os.path.dirname(os.path.abspath(__file__))
    if not os.path.isfile(os.path.join(here, "webdesk.py")):
        raise ImportError("webdesk.py was not found next to main.py")
    if here not in sys.path:
        sys.path.insert(0, here)
    import importlib
    return importlib.import_module("webdesk")


def _load_desktop_layer():
    """Import gui.py (the desktop layer) from next to this file. Raises ImportError with a reason."""
    here = os.path.dirname(os.path.abspath(__file__))
    if not os.path.isfile(os.path.join(here, "gui.py")):
        raise ImportError("gui.py was not found next to main.py")
    if here not in sys.path:
        sys.path.insert(0, here)
    import importlib
    return importlib.import_module("gui")


def _serve_forever():
    """`python main.py --serve`: start the shared host without anybody logged in, for a server (systemd / a
    supervisor). The operator who can run this command already controls the files, so no password is asked. It listens
    on this computer only and never with --lan / --tls: put a reverse proxy in front of it for the internet."""
    import signal
    term = Terminal()
    if not term.users and os.path.exists(term.passwd_path):
        sys.stderr.write("serve: home/.passwd exists but this user cannot read it (was the installer run as another user, e.g. with "
                         "sudo?). Fix with:  chown -R %s home  (as root)\n" % (os.environ.get("USER") or "<this user>"))
        return 4
    if not term.users:
        sys.stderr.write("serve: nothing is installed yet. Run  python main.py --text  once to create the first account.\n")
        return 3
    for alert in term.boot_alerts:
        sys.stderr.write("[boot guard] WARNING: %s\n" % alert)
    layer = _load_host_layer()
    ok, message = layer.start_server(term)
    if not ok:
        sys.stderr.write("serve: %s\n" % message)
        return 1
    server = layer.server_of(term)
    print("TerminalOS host is up: text port %d%s (this computer only)" % (
        server.bound[1], ", browser desktop port %d" % server.web_bound[1] if server.web_bound else ""), flush=True)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    stop.wait()
    layer.stop_server(term)
    print("TerminalOS host stopped.", flush=True)
    return 0


def main(argv=None):
    """The one entry point:  python main.py [--gui | --text] [--windowed] [--light]

    Default: the desktop when this is a real terminal and tkinter works, else the text bootloader.
    The desktop (gui.py) is a layer over the Terminal created here, never a second program."""
    argv = [a.lower() for a in (sys.argv[1:] if argv is None else argv)]
    known = {"--gui", "--text", "--windowed", "--light", "--dark", "-h", "--help", "--session", "--web", "--serve"}
    if any(a not in known for a in argv) or "-h" in argv or "--help" in argv:
        print("usage: python main.py [--gui | --text] [--windowed] [--light | --dark]\n"
              "  (no option)  desktop if this terminal can show one, otherwise text\n"
              "  --gui        always the desktop        --text   always the text terminal\n"
              "  --windowed   desktop in a normal window instead of full screen   --light / --dark   appearance\n"
              "  (the defaults for full screen and appearance come from config.cf)")
        return 0 if ("-h" in argv or "--help" in argv) else 2
    os.chdir(os.path.dirname(os.path.abspath(__file__)))      # ./home lives next to main.py
    if __name__ == "__main__":
        sys.modules.setdefault("main", sys.modules["__main__"])   # gui.py's `import main` = this very module
    if "--serve" in argv:                        # a server: the host runs by itself (systemd), see _serve_forever
        return _serve_forever()
    if "--session" in argv:                      # one network connection of the shared host (see host.py)
        if "--web" in argv:                      # ... from the browser desktop (see webdesk.py)
            return _load_webdesk_layer().child_main(Terminal(remote=True))
        return Terminal(remote=True).remote_main()
    forced = "--gui" in argv
    want_desktop = forced or ("--text" not in argv and sys.stdin.isatty() and sys.stdout.isatty())
    term = Terminal()
    if want_desktop:
        try:
            gui = _load_desktop_layer()
        except ImportError as e:
            if forced:
                sys.stderr.write(f"the desktop is not available: {e}\n")
                return 1
            gui = None
        if gui is not None:
            try:
                gui.run_desktop(term, windowed="--windowed" in argv or not term.config["fullscreen"],
                                light="--light" in argv or ("--dark" not in argv and term.config["default_theme"] == "light"))
                return 0
            except Exception as e:
                if forced:
                    sys.stderr.write(f"could not open the desktop: {type(e).__name__}: {e}\n")
                    return 1
                print(f"[desktop unavailable ({type(e).__name__}); starting the text terminal]")
    term.boot_sequence()
    return 0


if __name__ == "__main__":
    sys.exit(main())