# PyTerminal (TerminalOS)

A multi-user terminal emulator written for teaching, in plain Python (standard library only):

- accounts with their own home folders, administrators, a "hack the root" challenge
- plugins (commands and apps), a text browser and a real-browser engine
- an optional macOS-style Tk desktop (`gui.py`)
- **shared hosting**: a server that gives every visitor their own isolated process, with a terminal and a desktop in the browser
- a messenger between users and between hosts
- a built-in **Marketplace** (app and `market` command) that installs plugins from the PyTerminal-plugins library; Official plugins carry a star
- an update system: `update` reads the project's source on GitHub and shows what's new, `update install` (administrators) downloads, verifies and installs it and keeps your files
- a shared virtual NAS (Files > Shared, `~shared`), authenticator codes for administrators (`totp`), `doctor` / `host report`, guest visits, a `docs` command and Help app, and permissions for sandboxed plugins
- Trash and earlier versions for Shared, `find` / Search, text lessons (`lesson`), a plugin toolkit (`plugin new|check|pack`), notifications, files in messages, app windows for sandboxed plugins (browser desktop), a phone-friendly browser desktop, and `tools/pull_backup.py` to copy server backups to your own computer
- a first-run installer and "Boot Guard" (tamper evidence for the program files)

## Run it

**No Python? One click:** download the zip for your system from the Releases page (macOS Apple silicon / Intel, Windows, Linux), unzip it and start `Start TerminalOS.command` / `Start TerminalOS.bat` / `start-terminalos.sh`. It carries its own Python (nothing to install), and your data stays in its `home` folder. `READ ME FIRST.txt` inside the zip says what to do when macOS or Windows asks whether you trust it. The zips are built by GitHub Actions (`.github/workflows/bundle.yml`, `tools/make_bundle.py`) from this same source; nothing is compiled.

With Python already installed:

```bash
python3 -m venv venv && source venv/bin/activate
python main.py            # desktop if Tk works, otherwise text
python main.py --text     # text only
python main.py --serve    # shared host without a screen (see deploy/)
```

Python 3.9 or newer, no packages to install. The Tk desktop needs `tkinter`.

## Documents

- `How to Use TerminalOS.txt` - for users and administrators
- `How to Make a TerminalOS Plugin.txt` and `Suite Plugin Guide.txt` - plugins
- `SECURITY_REPORT.md` - what is protected, what is a deliberate risk, and what changed
- `CLAUDE.md` / `TerminalOS Guide for AI.txt` - architecture notes
- `deploy/` - run a shared host on a small server (systemd, nginx)

## Tests

```bash
source venv/bin/activate
python security_tests/core_features_test.py     # and the others listed in CLAUDE.md
```

## Plugins

Plugins live in a separate repository: **[PyTerminal-plugins](https://github.com/Andraniksuper/PyTerminal-plugins)**. Anyone can publish a plugin there, and update or remove their own. TerminalOS's Marketplace reads that library; plugins the maintainers mark **Official** run inside TerminalOS, all others in the plugin sandbox.

## Security

The "root password" and the key list are part of the teaching challenge and are in the source on purpose. Plugins run inside the
program once an administrator approves them or you switch the plugin sandbox off; every other plugin runs in a locked-down
read-only process (an extra layer, not an operating-system guarantee): only approve plugins you have read. See `SECURITY_REPORT.md`. Report real problems privately (see `SECURITY.md`).

## License

MIT, see `LICENSE`.
