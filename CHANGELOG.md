# Changelog

`update` reads this file from GitHub and shows the sections newer than your version before anything is installed.
Newest first; every section starts with `## <version>`.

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
