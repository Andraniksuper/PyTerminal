# Changelog

`update` reads this file from GitHub and shows the sections newer than your version before anything is installed.
Newest first; every section starts with `## <version>`.

## 2.0 - 2026-12-04
The big update: everything added in 1.01 to 1.05 (listed below in detail) in one release, plus one click to start.
New:
- **One-click downloads, no Python needed**: a zip for macOS (Apple silicon and Intel), Windows and Linux. Unzip it and start `Start TerminalOS.command` / `Start TerminalOS.bat` / `start-terminalos.sh`; the Python it needs is inside. It is the same source code (nothing is compiled), so `update`, Boot Guard and the plugin sandbox work as usual. Built by GitHub Actions; checked on Linux and (under Wine) Windows before release.
- **Russian and English** (1.05), **Trash and earlier versions, Search, lessons, plugin toolkit, notifications, files in messages, app windows for sandboxed plugins, a phone-friendly browser desktop** (1.04), **Shared disk, plugin permissions, signed updates with rollback, authenticator codes, `doctor`, Help, guest visits** (1.03), **updates from the project's source with a what's-new list** (1.02), **a messenger on its own port and the Doom app** (1.01).
- Also from the 1.x line: a shared host with a browser desktop, a messenger between hosts, a Marketplace, the plugin sandbox and Boot Guard.
Changed:
- **New usernames are lowercase only.** Accounts that already have capital letters keep working.
Fixed (since 1.0):
- Update backups made in the same second could be listed in the wrong order; two updates in the same second shared one backup folder; a failed update left an empty backup folder.
- Guest accounts were not removed when a browser visit ended, and guest visits shared the registration try limit.
- HSTS was missing on the HTTPS site, nginx showed its version and answered for any Host name (`deploy/root_harden.sh`).
- Several shared-host races: a process holding an old copy of the accounts could undo another process's registration, password change or admin change.

## 1.05 - 2026-12-02
New:
- **Russian and English**: `lang ru` / `lang en` / `lang default` set your language; Settings > Appearance has the same choice in the Tk desktop and the browser desktop (the browser also has a language button on the login page and picks Russian when the browser itself is Russian). `config.cf` `language` is the default for people who have not chosen. The boot menu, login, help and the desktop's labels, buttons and windows are translated; a text that has no translation yet stays English.
Changed:
- **New usernames are lowercase only** (letters a-z and digits). Accounts that already have capital letters keep working; `register`, the installer, self-registration, `rename` and the browser's "Create account" refuse capitals.

## 1.04 - 2026-12-01
New:
- **Trash and earlier versions for Shared**: deleting from Shared moves the file to a Trash (`trash`, `trash restore <id>`, Files > Shared > Trash) instead of removing it, and overwriting a Shared file keeps the last 5 versions (`versions <file>`, Files > Versions). Settings: `nas_trash_days`, `nas_trash_mb`, `nas_history`.
- **`find`** and the **Search** app search the names and text of your files and Shared; the browser desktop has a magnifier in the menu bar.
- **Lessons**: `lesson`, `lesson start <name>`, `lesson check`, plus a Lessons button in Help. Teachers write lessons as text files in `lessons/`; checks only look at files. Two lessons come with it.
- **Plugin toolkit**: `plugin new <name>`, `plugin check <file>` (what the code seems to need, what the sandbox refuses) and `plugin pack <file>` (a Marketplace-ready folder).
- **Notifications**: `notify`, the Notifications app and a bell in the browser desktop's menu bar (chat, update notices, your own notes).
- **Files in messages**: `chat attach <user[@host]> <file>` and `chat save <id>`, Attach / Save buttons in Messages (Tk and browser). Files also travel between hosts (paired, open and unsafe hosts), are covered by the signature / verification, are stored outside every folder and are saved only when the receiver asks. Settings: `chat_file_kb`, `chat_files_mb`.
- **App windows for sandboxed plugins**: with the `apps` permission a sandboxed plugin can have its own app window in the browser desktop. It still runs in the sandbox; TerminalOS checks the widgets it describes before drawing them.
- **A phone-friendly browser desktop**: one full-width window at a time, a scrolling dock and larger buttons on narrow screens.
- **`tools/pull_backup.py`** copies the newest server backup to your own computer (ssh + scp, SHA-256 checked, nothing unpacked).
Fixed:
- Two update backups made in the same second could be listed in the wrong order, so `update rollback` without a name could pick the older one.

## 1.03 - 2026-11-30
New:
- **Shared** (a virtual NAS) in Files for every account, in the Tk desktop and the browser desktop: everybody can create, edit, rename and delete there; `~shared` reaches it from the terminal; its size limit is `nas_mb` (1 GB by default, 0 = no limit, changeable in Settings > Config). Administrators also get **All**: every account's folder (never `.passwd`, `.admins` or other dot files).
- **Plugin permissions** for sandboxed plugins: a plugin declares what it needs in `# terminalos-permissions: own-data, apps, terminal-read, outside-sandbox`; you answer Allow / Deny once per version (terminal, Tk dialog or the page); `commands perms`, `commands perms revoke <plugin>` and Settings (Tk and browser) show and revoke the answers. `own-data` lets a plugin keep small files in its own data folder, and the parent process checks every request. Only a local administrator can let a plugin leave the sandbox (typed word); visitors never.
- **Updates are signed**: `update install` checks the project's signature (`UPDATE.sig`, public key in `updater.py`) over every file of the commit. `update backups` and `update rollback [name]` put an earlier version back.
- **Authenticator codes** (`totp setup`) for administrators: a 6-digit code after the password for sudo, root, update install, host approve and the other re-checks.
- **`doctor`** checks the installation (file owners, seal, ports, public messenger route, backups, storage ...); **`host report`** lists every account's space and last activity; the dashboard shows messenger deliveries per host; the running host checks GitHub daily (`host_update_check_hours`) and tells administrators at login.
- **`docs`** and the **Help** app search the user guide inside TerminalOS.
- **Guest visits** (`host_guest`): "Look around as a guest" on the login page, or `guest` at the text login: a temporary read-only account that is deleted when the visit ends.
Fixed:
- Two updates in the same second shared one backup folder, and a failed update left an empty backup folder behind.
- Found by the new live probe (`security_tests/live_probe.py`) before this release: guest accounts were not removed when a browser visit ended (the host now removes them and sweeps stragglers), and guest visits shared the registration try limit.
- Live check of the public site: HSTS was missing on HTTPS, nginx showed its version and answered for any Host name; `deploy/root_harden.sh` fixes all three (run once as root).

## 1.02 - 2026-11-29
- Updates now come from the project's source code on GitHub (the main branch), not from releases. `update` shows what's new (this list and the commit messages since your last update) before you install; every file is checked against what Git recorded for that commit.
- New setting `chat_hostname` (Settings > Config, `config set chat_hostname <domain>`): the public domain name or IP used for open messaging between hosts. It is hidden everywhere in the system and shown only by `config get chat_hostname` and in Settings > Config, so `host_name` can stay a short name such as `andrahost`.
- Messages that name this host by its `chat_hostname` are treated as local.

## 1.01 - 2026-11-28
- The messenger between hosts has its own port (`chat_port`, default 2381); the browser port no longer answers `/federation/*` while it is set, and messaging works with `host_web = false`. `deploy/root_chat_port.sh` adds the nginx route.
- New Doom app (Tk and browser desktop) next to the `doom` command.
- `update` and the Marketplace in the browser desktop.
