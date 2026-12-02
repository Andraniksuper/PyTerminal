"""Tests for v1.05: Russian / English (lang, tr, the page table) and lowercase-only new usernames. Layout copied from v104_test.

(old docstring) Tests for the v1.04 features: Trash and file history of Shared, `find`, lessons, the plugin toolkit, notifications,
files in chat, the pull-backup tool and sandboxed plugin windows.

    source venv/bin/activate && python security_tests/v104_test.py

Everything runs on a throw-away copy of the project; the real ./home is never touched.
"""
import builtins, contextlib, importlib.util, io, json, os, shutil, sys, tempfile, time

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:400]) if not ok and detail else ""), flush=True)


D = os.path.realpath(tempfile.mkdtemp(prefix="terminalos-v105test-"))
for f in ("main.py", "host.py", "webdesk.py", "webtk.py", "chat.py", "backup.py", "market.py", "updater.py", "sandbox.py", "config.cf", "hosting.cf", "How to Use TerminalOS.txt"):
    shutil.copy(os.path.join(PROJECT, f), D)
if os.path.isdir(os.path.join(PROJECT, "lessons")):
    shutil.copytree(os.path.join(PROJECT, "lessons"), os.path.join(D, "lessons"))
os.makedirs(os.path.join(D, "home"))
OLD = os.getcwd()
os.chdir(D)
sys.path.insert(0, D)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


core = load("main", os.path.join(D, "main.py"))
core.Terminal._ensure_user_venv = lambda self, u: None
core.CONFIG_DEFAULTS["plugin_sandbox"] = False
host = load("host", os.path.join(D, "host.py"))
chat = load("chat", os.path.join(D, "chat.py"))
HOME = os.path.join(D, "home")


def say(term, line, inputs=(), automated=False):
    it = iter(inputs)
    old = builtins.input
    builtins.input = lambda prompt="": next(it)
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            (term.execute_automated if automated else term.execute_command)(line)
    finally:
        builtins.input = old
    return buf.getvalue()


def make_user(term, name, pw="pw"):
    it = iter([name, pw])
    old = builtins.input
    builtins.input = lambda prompt="": next(it)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            term.register()
    finally:
        builtins.input = old



t = core.Terminal()
check("new usernames: capitals refused by register", not (lambda: (make_user(t, "Carl"), "Carl" in t.users)[1])())
make_user(t, "ann")
check("new usernames: lowercase accepted", "ann" in t.users)
check("create_account refuses capitals", core.Terminal.create_account(t, "Dora", "pw", venv=False)[0] is False and "Dora" not in t.users)
check("an existing account with capitals still passes the old rule", t._valid_username("Andranik") and not t._new_username_ok("Andranik"))
t._enter_user("ann")

check("default language is English", t.lang == "en" and "Available commands:" in say(t, "help"))
out = say(t, "lang ru")
check("lang ru switches", t.lang == "ru" and "Язык" in out, out)
check("the choice is stored in the user's folder", open(os.path.join(HOME, "ann", ".language")).read().strip() == "ru")
h = say(t, "help")
check("help is Russian", "Доступные команды:" in h and "Подсказки:" in h and "повысить права" in h, h[:300])
check("an unknown text stays English", core.tr("zzz not in table", "ru") == "zzz not in table")
check("a pattern with a name", core.tr("Account 'bob' created.", "ru") == "Учётная запись «bob» создана.")
check("a prefix key", core.tr("Delete notes.txt", "ru") == "Удалить notes.txt")
check("English text is never changed", core.tr("Delete notes.txt", "en") == "Delete notes.txt")
check("the other user is unaffected", make_user(t, "bob") is None and t.user_language("bob") == "en")
say(t, "lang default")
check("lang default forgets the choice", t.lang == "en" and not os.path.exists(os.path.join(HOME, "ann", ".language")))
check("lang with a bad value is refused", "usage" in say(t, "lang de") and t.lang == "en")
core.CONFIG_DEFAULTS["language"] = "ru"
t.config["language"] = "ru"
check("config.cf language is the default for people without a choice", t.lang == "ru")
check("every table entry is a non-empty string", all(isinstance(k, str) and isinstance(v, str) and v for k, v in core.I18N_RU.items()))
check("config.cf documents the key", "language" in open(os.path.join(D, "config.cf")).read())

import re
js = webdesk = None
webdesk = load("webdesk", os.path.join(D, "webdesk.py"))
check("the page carries the table and no placeholder is left", "__RU__" not in webdesk.PAGE_JS and "Доступные" not in webdesk.PAGE_JS.encode("ascii", "ignore").decode() and "\\u0414" in webdesk.PAGE_JS)
check("the page has the language switch and op", "setLang" in webdesk.PAGE_JS and "set_lang" in webdesk.PAGE_JS)

os.chdir(OLD)
shutil.rmtree(D, ignore_errors=True)
print("\n%d checks, %d failed" % (len(results), results.count(False)))
sys.exit(1 if False in results else 0)
