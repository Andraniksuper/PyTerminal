#!/bin/bash
# harden.sh - lock TerminalOS's "bootloader" files at the operating-system level.
#
#   sudo ./harden.sh           lock    (main.py, gui.py, host.py, webdesk.py, chat.py, installer.py, optional/, TerminalOS.app, venv/ and this folder become root-owned)
#   sudo ./harden.sh --undo    unlock  (give everything back to your macOS account so you can edit again)
#
# WHY: everything that runs before a user logs in (main.py, gui.py, the launcher, the Python in ./venv) is
# the "bootloader". Code inside TerminalOS cannot protect that: whoever can write those files controls
# the program, including who is admin. Only the operating system can stop that. After locking, an
# ordinary macOS account (no sudo) can still run the app and use ./home, but it can no longer edit,
# replace or rename the boot files.
#
# WHAT IT CHANGES: only owner/permissions (chown/chmod), nothing is deleted or rewritten.
#   - ./home (accounts, user folders, .admins, .root_pw, .boot_seal) stays yours: the app must write there.
#   - config.cf stays yours too: administrators change it through the app (config set / Settings > Config) and
#     Boot Guard seals it. Everything else (main.py, gui.py, ...) is locked.
#     Boot Guard (inside the app) watches those files.
#   - Python writes no __pycache__ any more (the folder is no longer writable by you). That is harmless.
#   - Claude Code / editors cannot change main.py or gui.py until you run --undo.
#
# WHAT IT DOES NOT PROTECT: anyone with sudo, the Homebrew Python itself, or plugins (they still run
# inside the program with full access). See "Threat model" in SECURITY_REPORT.md.
#
# Read it, then run it yourself. Nothing here is executed automatically.
set -euo pipefail

cd "$(dirname "$0")"
PROJECT="$(pwd)"
ITEMS=(main.py gui.py host.py webdesk.py webtk.py chat.py installer.py backup.py market.py updater.py sandbox.py optional TerminalOS.app venv)

if [ "$(id -u)" -ne 0 ]; then
    echo "This needs administrator rights.  Run:  sudo ./harden.sh [--undo]"
    exit 1
fi
OWNER="${SUDO_USER:-}"
if [ -z "$OWNER" ] || [ "$OWNER" = "root" ]; then
    echo "Run it through sudo from your normal account (so it knows whose files to give back)."
    exit 1
fi
for item in "${ITEMS[@]}"; do
    [ -e "$item" ] || { echo "Missing $item in $PROJECT - is this the TerminalOS folder?"; exit 1; }
done

case "${1:-}" in
    --undo)
        echo "Unlocking: giving $PROJECT back to $OWNER"
        chown "$OWNER":staff "$PROJECT"
        chmod 700 "$PROJECT"
        for item in "${ITEMS[@]}"; do
            chown -R "$OWNER":staff "$item"
            chmod -R u+rwX "$item"
        done
        echo "Done. You can edit the boot files again. Run 'boot seal' (admin) afterwards if you changed them."
        ;;
    "")
        echo "This will make these root-owned and read-only for your account:"
        printf '  %s\n' "$PROJECT (the folder itself, so files cannot be replaced)" "${ITEMS[@]/#/$PROJECT/}"
        echo "./home stays yours. Undo any time with:  sudo ./harden.sh --undo"
        read -r -p "Continue? [y/N] " answer
        [ "$answer" = "y" ] || [ "$answer" = "Y" ] || { echo "Cancelled."; exit 0; }
        chown root:wheel "$PROJECT"
        chmod 755 "$PROJECT"
        for item in "${ITEMS[@]}"; do
            chown -R root:wheel "$item"
            chmod -R u=rwX,go=rX "$item"
        done
        # config.cf is changed by administrators through the app (written in place, so the locked folder is fine)
        if [ -f config.cf ]; then
            chown "$OWNER":staff config.cf
            chmod 644 config.cf
        fi
        # ./home must stay writable by the app
        if [ -d home ]; then
            chown -R "$OWNER":staff home
        fi
        echo "Locked. The app still runs normally:  source venv/bin/activate && python main.py"
        ;;
    *)
        echo "usage: sudo ./harden.sh [--undo]"
        exit 1
        ;;
esac
