# PyTerminal security report

Scope: `main.py` and the plugin files in the first account's home folder (then `home/1/`). Every finding below was **run against the real program** in a throw-away copy (fresh `./home`, test users), first on the original code, then on the fixed code. Your real `home/`, `.passwd` and user folders were not touched.

- Before the fixes: **16 of 16** suspected issues reproduced, and the 3 control checks held.
- After the fixes: **14 blocked**, **4 accepted risks** (your decisions), **1 by design**, 0 still open.

## Results

| # | Severity | Issue | Evidence before | After |
|---|---|---|---|---|
| 01 | Critical | Root password is a base64 literal in `main.py` | Decoded from source; root granted after 2/7 key guesses | **Accepted risk** (kept by your choice) |
| 02 | Critical | Any user can become root with a `run` script that loops over `KEY_POOL` | `alice` → `root` | **Accepted risk** (kept by your choice) |
| 03 | Critical | `run` / `flash` / `pm flash` / `sandbox` run in the host process with full builtins | Script wrote a file outside `home`, read `.passwd`, and called `flash` through the `Terminal` object | **Accepted risk** (kept `exec` in-process, by your choice). Help text and docstring now say plainly it is not a sandbox |
| 04 | High | A plugin could replace built-ins (`login`, `whoami`, …) and stayed active for the next user | Bob's `whoami` printed alice's spoofed output | **Blocked.** Built-ins can't be replaced; plugin commands are removed at logout/user switch |
| 05 | High | `run`'s "no flash" rule bypassed with `pm flash` | Plugin loaded from inside `run` | **Blocked.** (updated) `pm flash` from a script now always asks the person at the keyboard; see "Change: scripts may use `pm`" at the end |
| 06 | High | `purge ..` / `surf --audit ..` accepted `..` as a username | `purge ..` targeted the project folder; audit read a file outside `home` | **Blocked.** Usernames validated everywhere (`_valid_username`, and `_user_home` refuses anything else) |
| 07 | High | `surf` host check bypass (`127.0.0.1:1@other-host`) and redirects to other hosts | Check accepts the address; urllib connects to the other host | **Blocked.** Real URL parsing, no `user:pass@`, redirects limited to the allow-list, env proxies ignored. Text mode now allows only `localhost:8080`. |
| 08 | High | Root had no folder boundary; boundary ignored symlinks | Root read a file outside `./home`; a symlink in `home` escaped | **Blocked.** `realpath` boundary; root confined to `./home` |
| 09 | High | `pip` passed any option through | `pip list --path <dir outside home>` read outside the home folder | **Blocked.** Per-subcommand option allow-list, plain package names only, runs in the user's home |
| 10 | Medium | One unsalted SHA-256 for passwords | Same password → same hash | **Blocked.** Salted PBKDF2-SHA256 (600,000 rounds), which every Python version has, so accounts work from `main.py` and `gui.py` whichever Python starts them. Old hashes upgrade on the owner's next login |
| 11 | Medium | `pm` "antivirus" prompt is a heuristic that in-process code can skip | Plugin loaded with no prompt | **Accepted risk** (follows from 03). Kept as a best-effort prompt and labelled as such in the code |
| 12 | Info | Pinned plugins run automatically at login | Marker file written at login | **By design** (documented) |
| 13 | Low | `edit` opened an unrestricted vim/vi/nano (shell escape) | `vim <file>` | **Blocked.** Launched in restricted mode (`-Z` / `-R`) |
| 14 | Medium | No limit on login attempts | Correct password accepted after 30 wrong guesses | **Blocked.** 5 failures lock the account for 30 s (users only; root unchanged) |
| 15 | High | `ALICE` and `alice` share one home folder on macOS | `ALICE` registered and read alice's private file | **Blocked.** Case-insensitive duplicate check on register |
| 16 | Low | `surf` printed raw terminal escape sequences from fetched pages | ESC bytes reached the terminal | **Blocked.** Control characters stripped from fetched text, links, history |
| C1–C3 | — | Controls: cross-user read, root-only commands as a normal user, wrong root credentials | Denied | Still denied |

Full evidence strings: `security_tests/results_before.json` and `results_after.json`.

## What I could not test live

- **Item 7:** the sandbox I ran in blocks local ports, so I could not start a test web server. It was proven at the logic level (the host check accepts the address, urllib connects to the other host) and the fix was verified the same way. The redirect check is in the code but was not exercised against a live server.
- **Item 16** was proven by calling the real render function with escape bytes, not through a live page.
- **Item 9** used the project's existing `venv` read-only to run the real `pip`.

## Normal use still works

I also ran the real boot menu end to end (real venv, piped input): register, login, `mkdir`, `cd`, `write`, `cat`, `ls`, `touch`, `rm`, `flash` + plugin command, `pm list/pin/status`, auto-restore of the pinned plugin at login, `surf` (mock pages), `pip list/show`, `help`, logout, an old-format account logging in and being upgraded, lockout after 5 failures, and root elevation with `sysstat`, `usermod`, `pm audit`, `purge` and `login <user>`.

## Things you should know

- **Existing accounts keep working.** `1` and `anna` still have old-format hashes in `home/.passwd`; each is upgraded automatically the first time that user logs in. I did not edit `.passwd`.
- **Lockout trade-off:** it is per account and in memory, so someone can lock a user out for 30 s by guessing wrongly, and a restart clears it.
- **Deviation from the plan on item 11:** I kept the `pm` confirmation prompt instead of removing it. It can't stop hostile in-process code, but removing it would only lower protection for honest use.
- **Root:** unchanged as you asked (password in source, 7-word key pool, no attempt limit). `suite_offical_plugin.py` and `exploit_root.py` were left alone.
- **Not changed, low risk:** a deleted user's home folder is reused (with its files and pinned plugins) if the same name is registered again; `login <user> <password>` shows the password on screen; `pwd` shows the host path.

## Re-running the checks

```bash
python3 -I security_tests/sec_harness.py --target main.py --mode after --out /tmp/result.json
```

`security_tests/main_before_fixes.py` is the original `main.py`; run the harness with `--mode before` against it to see the vulnerable behaviour again.

## Administrators (added later)

A new, opt-in privilege layer. It does not change the accepted risks above (01, 02, 03, 11): the built-in root password + RAM key route still works for anyone until an admin sets a custom root password.

- **Who is an admin:** the first account ever created is the default administrator and can never be removed. Other users become admins only when an administrator grants it (Settings > Accounts or `admin grant <user>`). Stored in `home/.admins`; names are validated on load, so a hand-edited file cannot add unknown accounts or path tricks.
- **What admins can do:** log in as root with their own password (no RAM key), grant/revoke admin, set/reset the root password. Standard users are denied all three (checked inside each action, not only in the UI).
- **Re-authentication:** granting/revoking admin and changing the root password ask for the caller's own password again. The prompt goes to the person at the keyboard, so a plugin or `run` script cannot do these silently (a script that tries gets an `EOFError`; tested).
- **Root password:** a custom one is stored as a salted PBKDF2 hash in `home/.root_pw` (mode 600). Resetting removes the file and the built-in password applies again. While a custom password is set, the "hack" plugin and `exploit_root.py` (which use the built-in one) no longer work, which is the point.
- **Limits (unchanged by design):** plugins and `run` scripts run inside the program with full host access, so hostile in-process code could still edit `home/.admins` or `home/.root_pw` directly. Admin rights are a guard rail for honest use, not a sandbox.
- **Tested:** `security_tests/admin_test.py` (45 checks) and the admin/standard-user scenarios in `security_tests/gui_test.py`.

## Threat model: "what if someone changes the bootloader?"

**The question.** Whatever runs before anything else is trusted by everything after it. If someone adds code
there, it can give them admin, read passwords, or switch the protections off.

**What the "bootloader" is here.** Everything that runs before a user logs in: `main.py` (`boot_sequence`,
the admin and root-password rules), `gui.py` (the login screen), the `TerminalOS.app` launcher, the Python
in `./venv` (it runs `sitecustomize` and `.pth` files at start-up) and the Python install itself. They are
ordinary files owned by the Mac account that runs the app.

**The honest answer: you are right.** Anyone who can write those files controls the program, including who is
admin, and no code *inside* the program can stop that, because the program is the thing being edited. Real
computers have the same problem (a "bootkit" or "evil maid" attack). The fix there comes from outside the
code being protected: Secure Boot, a signed boot chain, files owned by another account.

**Who can reach the boot files here:**

| Who | Can they edit the boot files? |
| --- | --- |
| A user working in TerminalOS (terminal, Files, TextEdit, `edit`, `pip`) | No: the folder boundary keeps them in their own home. |
| A **plugin, `run` script or `sandbox` REPL** | **Yes.** They run inside the program with full access to the Mac account (accepted risk 03). This is the realistic path, and a pinned plugin runs at every login. |
| Someone using the same Mac account (text editor, Terminal, Finder) | Yes, until the files are locked at OS level (`harden.sh`). |
| Someone with `sudo` | Yes, always. |

**What was added**

1. **Boot Guard (tamper evidence, inside the app).** The first start records SHA-256 fingerprints of `main.py` and
   `gui.py` and of `.passwd`, `.admins` and `.root_pw` in `home/.boot_seal`. The app refreshes the privilege-file
   fingerprints only when *it* changes them (grant admin, set root password, new account), never the code ones.
   At every start, before any account is trusted:
   - `.admins` or `.root_pw` edited outside the app: the **sealed copy is restored** and a warning is shown on the
     login screen (and in the text bootloader). So "add myself as admin by editing a file" does not survive a restart.
   - `.passwd` edited outside: reported (it cannot be restored without losing accounts); a user added that way is
     never an admin.
   - `main.py` / `gui.py` changed, added or removed since the seal: reported until an administrator reviews it and
     runs `boot seal` (or Settings > Security > Re-seal). Everything is logged to `home/.boot_log`.
   - Commands: `boot status | log | seal` (administrators and root; sealing asks for the admin's own password).
2. **`harden.sh` (OS-level).** Run it yourself with `sudo`. It makes the boot files, the launcher, `./venv` and the
   project folder root-owned and read-only for your account, so a normal macOS account can run the app but cannot
   edit, replace or rename them. `sudo ./harden.sh --undo` reverses it. It was **not run**; it needs your password
   and it also locks Claude Code and your editor out of those files until you undo it.

**What this still does not stop (tested and documented in `security_tests/core_features_test.py`)**

- Someone who rewrites `main.py` can simply remove the Boot Guard, and a plugin that knows how it works can rewrite
  the seal as well. Deleting the seal first lets an edited `.admins` through; that is reported ("no seal") and
  logged but not undone. Boot Guard catches mistakes, naive edits and noisy tampering. It is not a lock.
- The real fix for the plugin path is to run plugins and `run` scripts in a separate, OS-restricted process
  instead of inside the program. That was offered earlier and you chose to keep in-process execution, so it
  stays an accepted risk (03, 11). Together with `harden.sh` it would close both paths.
- Plugin GUI apps (new) are plugin code too: same rights, same risk. They are always labelled "plugin".

## Change: `flash` is now `pm flash`

The stand-alone `flash` command was removed; plugins load only through `pm flash <file.py>` (same checks, same
`register_command` / `register_app`; it now also needs a logged-in user and appears in "Flashed plugins this
session"). `flash` stays a reserved name, so a plugin cannot register it. The findings above describe the
original code and are kept as run; the test harness now uses `pm flash` where it used `flash`.

## Change: the desktop is a layer on `main.py`

`main.py` is the only entry point (`python main.py [--gui|--text] [--windowed] [--light]`, or the `gui` command).
`gui.py` no longer builds its own Terminal: it attaches to the one `main.py` created, and `python gui.py` is just a
shim for `python main.py --gui`. Nothing about who is trusted changed: the `gui` command needs a logged-in user
(it skips the login screen only because that user already logged in), refuses to run from `run` scripts and from
non-main threads, and `gui` is a reserved command name. Boot Guard still fingerprints `main.py` and `gui.py`.

## Change: scripts may use `pm` and plugin commands (loading a plugin asks the user)

`run` scripts, plugin code (`terminal_run`) and GUI apps (`win.run`) may now run plugin commands and `pm`. Commands
they send go through `Terminal.execute_automated`, which marks them as automated (per thread); `pm flash`, `pm restore`,
`pm unpin` and `pm remove` then ask the person at the keyboard (`pm pin` keeps its own Y/N question, read-only
subcommands do not ask). The question uses the real input (`sys.__stdin__`), so a script cannot answer it; no answer
counts as no; a GUI app runs on the GUI thread, which cannot be asked, so it is always refused. `gui` is still
refused inside scripts. Item 05 above now reads: "`pm flash` from a script never loads a plugin without asking the
person (or against their 'no')" (harness item 05 was rewritten that way; its original "before" evidence is kept in
`results_before.json`). In-process code can still skip the question (accepted risks 03 and 11).

## Change: plugins can ask for GUI mode (`request_gui`)

Plugins and `run` scripts get `request_gui(reason, launch)`. It only ever asks the person at the keyboard (real
input, like the `pm flash` question) and cannot open the desktop itself; the plugin's text is stripped of control
characters and cut to 100 characters so it cannot fake a system message; a "no" is remembered until logout; background
threads are refused. A "yes" opens the desktop after the current command returns, on the same logged-in session
(no new login). `launch` can only name an app that a plugin registered. In-process code could still call the
desktop code directly (accepted risk 03).

## Change: permission shells for plugin apps (`win.run_in_terminal`)

GUI apps run on the GUI thread, which cannot be asked questions, so `win.run` refuses anything that needs the person
(it says to use `win.run_in_terminal`). `run_in_terminal` opens a temporary Terminal window titled with the app name
and "(plugin)", shows the exact command (control characters stripped, 200 characters max) and asks `y/n` before running
anything; the command then runs on a helper thread whose input and output belong only to that window (per-thread routing
in `GuiStream` / `read_line`), so a plugin cannot answer or watch the main Terminal's prompts. One window at a time;
`login`, `logout`, `exit`, `root`, `rootpw`, `admin`, `boot`, `usermod`, `purge`, `gui`, `edit`, `sandbox` and `clear` are
refused; closing the window cancels. Limit: it is still plugin code; in-process code can bypass all of this
(accepted risks 03 and 11), and a plugin can lie in its own widgets, so the person decides from the command text shown
by TerminalOS, not from the plugin's description.

## Change: config.cf, wallpaper folders and freeze fixes

- **`config.cf`** (project root) is a sealed boot file: Boot Guard fingerprints it with `main.py` and `gui.py`. It is read
  only while it matches the seal; an edited, unsealed file is ignored (built-in defaults apply) and reported until an
  administrator reviews it and runs `boot seal`. `config set` / Settings > Config (administrators or root, own password)
  only write the file; they never seal it. Only low-risk knobs exist (lockout count / seconds, plugin-app limit, desktop
  defaults, wallpaper size limit); the root password, the RAM key pool and in-process exec are deliberately not
  configurable. Limit: it is tamper EVIDENCE like the rest of Boot Guard: someone who can rewrite the seal as well can
  still change the settings (and `harden.sh` leaves `config.cf` user-writable so administrators can use the app to edit it).
  Setting `login_max_failures` / `login_lock_seconds` high or to 0 weakens the lockout; that is the administrators' choice.
- **Wallpaper folders:** every account has `<home>/wallpapers`. The desktop lists only plain files with a picture
  extension (no symlinks, no hidden files, size <= `wallpaper_max_mb`) whose real path is inside that folder; the picture
  tool (`sips`) is called with an argument list and an absolute path (no shell, no option injection) on a helper thread, and
  its output is cached inside the user's own home.
- **Freezes:** the desktop's output pump could stop for good after one failing event; a failing plugin command ended the
  shell; a user's first login waited ~4 s for `python -m venv` with no sign of life. Fixed (see CLAUDE.md, "Freeze guards").


## Change note: the desktop Browser opens any web site

By request, the desktop Browser app can now open any `http://` / `https://` site, while the text browser (`surf`) is limited to `localhost:8080`.
- Text mode: `_local_url` accepts only `localhost` / `127.0.0.1` on port 8080 (`0.0.0.0` and every other port are refused); redirects must stay on that address.
- Desktop: `Terminal._web_url` accepts only http(s), no `user:pass@`, no spaces/control characters, a real host; redirects and clicked links may only go to http(s) (never `file:`, `ftp:`, `javascript:`, `data:`). Pages load on a helper thread (12 s timeout, 600 kB limit), only text-type responses are shown, control characters are stripped before display, no scripts run. The system proxy setting is honoured.
- Consequence to know about: the desktop Browser can also reach addresses on your own machine and network (localhost services, router pages), because "any site" includes them. It sends no cookies and cannot run scripts, but it can read what such a page returns.

## Change note: stylesheets in the desktop Browser, interactive temporary shell for plugin apps

- **Stylesheets.** The desktop Browser loads a page's own `<style>` blocks and linked stylesheets (at most 8, 300 kB each, 500 kB in total) and applies a subset of CSS to the text. It still runs no JavaScript and never loads images, fonts, videos or `url(...)` resources. Stylesheets are fetched like pages (http / https only, redirects checked, no cookies, proxy bypass for this machine), and a public page cannot make the browser request a stylesheet from localhost or a private network. Fetching and parsing run on a helper thread with time and size limits; text colours are forced to stay readable on the page background.
- **`win.open_shell`.** A plugin app can ask for a temporary shell the person types in. The person answers `y/n` first; the app gets no output and no keystrokes back, cannot type into it, and `suggest` text is never run. Identity / privilege commands are refused inside it (`TEMP_SHELL_DENIED`), it has its own current folder, and the window names the app as "(plugin)". It is the person's own shell, with their own rights, like the main Terminal; a plugin is still ordinary in-process code (accepted risk), so this feature does not make a malicious plugin more powerful, it gives an honest plugin a way to ask.

## Change note: the desktop Browser can use a real engine (Chrome); Launcher, Photos, Desktop, accounts

- **Real engine.** When Chrome / Chromium / Edge / Brave is installed the Browser runs it headless in a separate process and shows its pictures; the page's JavaScript therefore runs, but inside Chrome and its own sandbox, never in Python or Tk. Chrome is started WITHOUT a network debugging port (DevTools over a private pipe), without `--no-sandbox`, with a per-user profile folder (`home/<user>/.browser_profile`, mode 0700; cookies and logins persist there until File > Clear Browsing Data). Only the address the person typed (checked by `_web_url`, http / https only) is opened; any navigation to another scheme (`file:`, `chrome:`, `data:`, `view-source:` ...) is sent back to `about:blank`; new tabs and `window.open` are folded into the same window; downloads are denied; JavaScript dialogs are answered automatically. Consequences you should know: a web page can now run scripts and read everything a normal browser page can (including servers on your own machine and network, like in any browser); cookies are stored on disk in the user's home; Chrome itself must be kept up to date. The text engine (no scripts) remains as the fallback and is selectable with the Engine button.
- **Accounts.** `passwd` / `rename` (and Settings > Accounts): everyone for their own account, administrators for standard users, another administrator only via the default administrator, the default administrator only by themselves or root; every change re-asks the caller's own password, names go through `_valid_username`, taken names and existing folders are refused, `.passwd`, `.admins` and the Boot Guard seal are rewritten together. Passwords are never taken from the command line.
- **Desktop folder.** `home/<user>/Desktop` is created for every account; the desktop shows it as icons and creates files in it only with validated names (no path separators), folders are removed only when empty.
- **Photos.** Reads pictures only from the user's own home (no symlinks, hidden files, venv, or files over the size limit); conversion happens in helper threads with `sips` (argument list, no shell).
- **Launcher / Dock.** A per-user pin list in `.desktop.json`; names are validated when loaded; plugin apps are never pinned automatically.

## Change note: Firefox engine and `sudo`

- **Firefox engine.** Firefox has no pipe mode for remote control, so while the Firefox engine runs it listens on a random port on `127.0.0.1` for WebDriver BiDi (any local process of the same machine could connect to that port while Firefox is open; it is closed when the Browser window closes). It runs headless with its own profile folder (`.browser_profile_firefox`, 0700), telemetry, updates and permission prompts off (`user.js`), and the same navigation limits as Chrome (only http / https; new tabs folded into the window; dialogs answered automatically). Unlike Chrome it cannot deny downloads: Firefox saves them into its own profile folder. Chrome stays the default because it needs no open port.
- **Leftover engines.** A stale browser process that still holds a profile (crash, killed desktop) is found by its pid file AND a check that its command line names that exact profile folder before it is stopped.
- **sudo.** `sudo <command>` runs one command as root for an administrator after that administrator's own password, every time; no timestamp / cached elevation. Elevation is thread-local (`_ctx.sudo`), so another thread (a plugin app, a temporary shell) never sees root; identity and interactive commands (`sudo login logout exit root gui edit sandbox`) are refused; uses are logged by command name (never the arguments) in `.boot_log`; a standard user is refused without a password prompt. It gives an administrator nothing new: they could already `root`. It is a convenience that limits how long root lasts.

## Change note: command selection, suite extras, shared hosting, installer

**Command selection (`commands`, Settings > Commands).** Every plugin command and app is recorded with the plugin file it came from (`Terminal._plugin_pool`). A user can switch each one off; the choice is a private file in their own home folder (`.command_prefs.json`, validated on load, 0600) and is applied again whenever the plugin is loaded. Built-in commands cannot be switched off (they are not in the pool). The choice only hides things for that user; it is not a security control.

**Suite extras.** The suite plugin gained 14 commands and 6 desktop apps. They run in-process like every plugin (accepted design). New helpers for `pm flash` plugins: `user_home()`, `plugin_dir(shared)`, `resolve_path()`; the suite's `backup`/`restore` refuse `..`, absolute names, drive names, symlink entries and archives over 500 MB / 20,000 files; `calc` evaluates through an AST whitelist (no names but its own, bounded powers); `schedule` only runs an allow-list of harmless commands, at most 20 jobs, and a job ends when its owner logs out; `msg` mailboxes are validated user names, 100 messages, control characters stripped. The Hacking Lab invents its own secrets and never touches real accounts or the root password.

**Shared hosting (`host.py`, `host` command).** A new network service, so a new threat model:
- Every connection is its own process (`main.py --session`), started with a minimal environment, `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE` and its own process group; the host process never executes anything a visitor types. The visitor's `Terminal(remote=True)` has the commands in `REMOTE_BLOCKED` removed (`run sandbox edit pip surf gui sudo root login usermod purge sysstat admin rootpw boot config rename host factory`), cannot register apps or request the GUI, and `pm flash` only loads plugins an administrator approved with `host approve` (file path + SHA-256 in `home/.host_plugins.json`, re-hashed on every load; the administrator's copy runs, never the visitor's). Pinned plugins of a visitor are only restored if approved.
- The server moves bytes only: telnet commands and control characters are stripped, lines are capped at 4096 characters, and it enforces `host_max_sessions`, `host_per_ip`, a 60-second login deadline, an idle timeout, three login tries per connection and a 5-minute ban of an address after 5 failed logins (all in the sealed `config.cf`). The log (`home/.host.log`, 0600) never contains passwords.
- Defaults are conservative: it listens on 127.0.0.1 only; `--lan` needs `host_lan = true` in the sealed config and a typed confirmation; `host start/approve` re-ask the administrator's own password and refuse to run from a script, a plugin or a remote session. The first account is never created remotely.
- Limits you should know: the wire is plain TCP unless `--tls cert key` is given, so passwords cross it as typed (use an SSH tunnel or a trusted network); there is no per-user disk quota yet (a visitor can fill the disk with many files; one file is capped at 100 MB); an approved plugin runs with full access to the machine, so approve only reviewed code; the per-account lockout lives in each session's own process, the per-address ban in the server.

**Browser desktop for shared hosting (`webdesk.py`).** A second network surface (`host_web`, default on, `host_web_port` 2380; it starts and stops with `host start`, listens on 127.0.0.1 unless `--lan`, and is HTTPS/WSS with `--tls`). Design choices:
- A visitor is still their own process (`main.py --session --web`) running a `Terminal(remote=True)`: the same blocked commands, approved-plugins-only rule, resource limits and process group as text visitors. The host process only moves messages: each WebSocket frame must be a masked, size-limited JSON object, which is re-serialised to one line for the child; the child writes one JSON line per answer and its own `print` output is redirected into messages, so nothing a visitor types or a plugin prints reaches the host's terminal or breaks the protocol.
- The page is served from `webdesk.py` (sealed by Boot Guard, locked by `harden.sh`) with `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'`, `nosniff`, `no-store`. The script never builds markup (no `innerHTML`, `eval`, inline handlers), so file names, file contents and shell output cannot inject script; this is asserted by `webdesk_test.py`.
- A WebSocket is accepted only when its `Origin` matches `Host` (another site's page cannot drive a visitor's session) and only counts as a visitor once open; it then follows `host_max_sessions`, `host_per_ip`, the login deadline, the idle timeout, the three-tries rule and the failed-login ban. Page requests alone never occupy a session; at most 32 half-finished connections are kept.
- File windows use paths relative to the visitor's home. The child refuses `..`, absolute paths, names starting with a dot, backslashes and control characters, links (a link is neither listed nor followed), anything whose real path leaves the home, and the top-level `venv`; it checks the real path again with the core's `_inside_boundary`. Limits: text 200 kB, upload 350 kB, download / picture 2 MB, 500 entries per folder, 200 pictures; pictures are only png / jpg / gif / webp / bmp with a fixed server-side MIME type (no SVG). Deleting a folder works only when it is empty.
- Limits you should know: like text hosting there is no per-user disk quota; the web port is plain HTTP unless `--tls`, so passwords cross it as typed; the browser desktop trusts the visitor's browser only for display (every right is checked in the child).
- `main.py`, `host.py`, `webdesk.py` and `config.cf` changed: an administrator must run `boot seal`.

**Audit of the newest code (2026-11-28): bugs found and fixed.**
1. *Stale account writes (important).* Every process (each visitor of a shared host) kept its own copy of `.passwd` / `.admins` and saved the WHOLE copy on any change, so a long-running session undid other processes' work: a new registration vanished, a changed password reverted to the old (known) one, a removed account came back, a revoked administrator could be restored; simultaneous registrations lost accounts and could create case-duplicate names. Also every process start rewrote `.admins`. Fix: all changes run in `Terminal._accounts_txn()` (cross-process lock `home/.passwd.lock`, re-read, check again, save; unreadable files change nothing); starting a process no longer rewrites `.admins`; temp files have unique names (the shared `.boot_seal.tmp` made concurrent writers fail). Tests: `host_test` (stale writes, 8 simultaneous registrations).
2. *Visitors could reach private machines through unsafe-host messages.* `chat_plain_lan` defaulted to true; now false (set true on a private host). IPv6 addresses that wrap IPv4 (NAT64, 6to4, Teredo, mapped) are refused by `public_address`.
3. *Outbox flooding.* A user could queue unlimited messages for unreachable hosts (slow worker, big file). New `chat_outbox_max` (50) per user.
4. *Frozen visitor process.* The host never read a child's stderr pipe; a plugin that kept printing errors filled the pipe and froze its own session. stderr is now discarded.
5. *Account expiry could remove a new administrator.* The sweeper used its own stale admin list; it now re-reads under the lock.
6. *Invalid JSON from plugin apps.* NaN / infinity in canvas coordinates made a whole batch unreadable for the page; `webtk` replaces them.
7. *Plugin repository CI trusted the pull request's own checker.* A pull request could weaken `tools/check_pr.py` and pass its own check; CI now runs the BASE branch's tools (code-owner review is still required).
8. Smaller: the `_warned` approval table is bounded; the systemd unit drops all capabilities, restricts address families / namespaces / realtime, `UMask=0077`; nginx sends HSTS; duplicate `host_max_accounts` key removed.
Known and left (documented): spam from open hosts can push older messages out of a user's capped inbox; an approved plugin is trusted code (it runs unsandboxed by design: approve only what you have read). Unauthenticated connection floods are now bounded (see "Connection floods" below) but a determined flood from many addresses can still keep the few pending places busy: nginx's rate limit and ufw are the next layer.

**Plugin apps in the browser (`webtk.py`).** Approved plugins can now register apps in a browser session. Nothing new runs: the app code is the approved (hash-checked) plugin, running in the visitor's own process exactly like its commands; `webtk` replaces `tkinter` there and only records widgets. The page receives plain data (kinds, cleaned options, geometry), draws it with DOM and `textContent`, checks every colour / size, never evaluates anything, and sends back small copied-field events. Limits: 600 widgets and 3000 canvas items per window, 8 windows, 200 kB text, 300 queued events. No new files or ports. `main.py`, `webdesk.py`, `webtk.py` changed: `boot seal`.

**Messages to unsafe hosts (`chat_plain`).** Hosts without a domain / HTTPS can exchange messages only after the sending user approved the host (warning shown, Approve works after `chat_plain_wait` seconds, remembered per user and host, enforced in `send()`). Honest limits: the text is readable on the network and anybody on the path can change it or answer the call back; the receiver trusts the address it sees. The sender must be reachable on its web port. SSRF: loopback / link-local / multicast / reserved are never contacted, private networks only with `chat_plain_lan` (set false on a public server). `chat_plain = false` switches it off.

**Plugin sandbox (`sandbox.py`, on by default).** Before this, every plugin ran inside TerminalOS with the program's full rights. Now a plugin runs trusted only when (a) an administrator approved exactly that file (`host approve`, SHA-256), (b) its bytes equal a plugin that ships with TerminalOS (`OFFICIAL_PLUGIN_SHA256` in sealed `main.py`; local sessions only), or (c) the sandbox is switched off for that user (`commands sandbox off` / Settings > Commands: the warning is shown, a 5-second wait, then the word OFF; never from a script, plugin or visitor) or for the whole host (`plugin_sandbox = false`). Every other plugin runs in its own process (`python -I -S sandbox.py --worker`, tiny environment, new session):
- *What it can do:* compute, print (control characters stripped, output capped at 1 MB per call), read the user's own folder, add commands, ask the person a question (marked `[plugin sandbox]`), run read-only commands through `terminal_run` (`ls cat pwd whoami date echo help hostname who quota uptime`).
- *What it cannot do:* write / create / rename / delete any file, read other users' folders, `home/.passwd` or the program, start programs, fork, use the network, load native code, register GUI apps, ask for root, or run longer than `sandbox_call_seconds` (then it is killed) or use more than `sandbox_memory_mb`. The worker never imports `main.py`, so it cannot reach the Terminal object, accounts or key pool.
- *How:* (1) a separate process with `RLIMIT_FSIZE = 0` (no file can grow), CPU / memory / open-file limits and no inherited descriptors; (2) an audit hook (`sys.addaudithook`, cannot be removed) that refuses writes, mutating calls, subprocess / socket / ctypes events and reads outside the user's folder and the Python installation, plus dangerous modules made unimportable; (3) on macOS the process is also started under `sandbox-exec` (deny network, deny file writes, deny fork) when that works on the machine, otherwise the other layers alone are used. Tested with a hostile plugin (`sandbox_test.py`, 35 checks): writes, `os.open` with write flags, mkdir / remove / rename / symlink, `os.system`, fork, subprocess / socket / ctypes / sqlite imports, reading `../.passwd` and another user's file, `os.listdir('/')`, `chdir ..`, `shutil`, `pathlib`, `tempfile`, `os.kill`, loading an extension module by path and re-importing a removed module are all refused; an infinite loop is stopped; a plugin that changed after approval is sandboxed again.
- *Honest limits:* the audit hook is defence in depth, not an operating-system boundary: `os.stat` and similar calls have no audit event, so a sandboxed plugin can learn that a path outside its folder exists; on Linux there is no OS layer of its own (the shipped systemd unit adds `ProtectSystem=strict`, an empty capability set and address-family limits). It is meant to stop buggy, curious or careless plugins, not to be the only defence against a skilled attacker who may run arbitrary Python. Windows is not supported (the plugin is refused, not run).
- *Shared hosts:* visitors can only load plugins you approved, unless you set `host_user_plugins = sandbox`: then their OWN files run in the sandbox. A visitor can never run an unsandboxed plugin of their own (the visitor's process can read `home/.passwd`), and cannot switch the sandbox off. Approved plugins on a host still run unsandboxed, so approve only what you have read.
- *What changed for existing plugins:* sandboxed plugins cannot register apps, store data in `plugin_dir()` (read-only) or use `request_gui`, `require_root` or write commands through `terminal_run`. The sample `parrot.py` (animation escape codes are stripped) and `exploit_root.py` (needs `key_list`) are not shipped plugins: approve them (`host approve`) or switch your own sandbox off to run them as before.
- `sandbox.py` is new sealed boot code (`BOOT_CODE_FILES`, `harden.sh`). The security harness still reports 14 BLOCKED / 4 ACCEPTED RISK / 1 BY DESIGN because it tests the in-process behaviour with the sandbox off (`plugin_sandbox` is false in its throw-away copy).

**Idle browser visitors (`webdesk.py`).** The idle timeout `host_idle_minutes` never fired for a browser visitor: the page polls the host (unread badge every 5 s, an open Messages window every 2 s) and every non-ping message counted as activity, so an abandoned tab held one of `host_max_sessions` forever. Now the page marks its own polling `bg` (not activity) and reports real activity (key, click, touch, wheel, mouse move) with a throttled `ping` marked `active`; the server counts only that and ordinary requests (`webdesk_test.py`). Idle is a housekeeping rule, not a security boundary: a page can fake activity. A page inside the Browser window's frame cannot be seen by the desktop page, so reading there for longer than the limit ends the session.

**Connection floods (`host.py`).** New limits in `hosting.cf`: `host_pending_max` (visitors that are connected but not logged in yet, all addresses together; the rest are refused until some log in or time out), `host_pending_idle` (a TEXT connection that sends nothing is closed after that many seconds), `host_connect_per_minute` (new connections per address per minute; refused, not banned, and the table of addresses is bounded). Logged-in visitors keep their places however many half-open connections an attacker holds. Residual risk: a few attackers on different addresses can occupy the pending places; nginx's rate limit, `host_per_ip` and the ban list still apply (`host_test.py`).

**Storage limits (`storage_user_mb`, `storage_total_mb`).** Every write the app makes for a user (`write`, the inline and desktop editors, TextEdit, the browser desktop's write and upload) first asks `Terminal.storage_problem(path, bytes)`. Usage is a bounded, cached walk (no symlinks followed, the user's `venv` not counted); a passed check adds its own bytes to the cache so a loop of writes cannot sneak past; a write that does not grow a file is always allowed (that is how a full account frees room); root is exempt; the first message tells the user what to do. `quota` shows the numbers. Not metered: code that runs inside TerminalOS (the external editor, approved plugins) while it writes. It is caught by the next metered write, and `host dashboard` shows the usage. The per-process `host_file_mb` limit still caps one file.

**Backups (`backup.py`, `sysbackup`).** `sysbackup create` (administrators, own password) packs `home/` into `backups/terminalos-<time>.tar.gz` next to the code (directory 0700, archive 0600; the archive holds the password hashes, so it is as sensitive as `home/` itself; `--no-secrets` leaves them out). The privilege files are read under the same cross-process lock as every account change, so an archive never holds a half-written file; symlinks and per-user venvs are skipped. `sysbackup restore` is for the default administrator only (own password and the typed word RESTORE, never from a script, refused while visitors are connected). It validates EVERY member before touching anything (only plain files and folders under `home/`, no absolute or `..` names, no links or devices, bounded count and size, needs a manifest), unpacks into a staging folder beside `home/`, then swaps; the old data stays as `home.before-restore-<time>`. Hostile archives (`../` names, absolute names, symlinks, hard links, no manifest, foreign folders, a damaged file) are refused with nothing changed (`backup_test.py`). `host_backup_hours` makes the running host do it on a timer. After a restore Boot Guard reports changed privilege files: an administrator runs `boot seal`. The command is `sysbackup` because the suite plugin owns the name `backup`.

**Marketplace (`market.py`, `market`, Marketplace app).**
- Source: only `https://raw.githubusercontent.com/Andraniksuper/PyTerminal-plugins/main/` (host, repository and branch are constants in the sealed `market.py`; no setting can redirect it). Certificate checked, no redirects, answers capped (`market_max_kb` for plugin files, 400 KB for the index), index entries validated field by field, text from the library cleaned of control and bidi characters. A download is saved only when its SHA-256 equals the one in `index.json`.
- Official: the repository's `OFFICIAL` file (only maintainers can change it: `check_pr` and CODEOWNERS) turns into `"official": true` in `index.json`. `Terminal.plugin_mode` returns `trusted` (no sandbox) for a file that is in the user's own `.market.json` record as Official, with exactly the recorded SHA-256, and the plugin did not ask for the sandbox (`"sandbox": true`). Any change to the bytes, another account's copy, a file not installed through the Marketplace and every remote session fall back to the normal rule (sandbox). Community plugins install the same way but stay sandboxed.
- Trust decision (accepted by the owner): Official plugins run inside TerminalOS, so a compromise of that GitHub repository or of the maintainer account could ship code that runs unsandboxed on machines that install or update from it. Mitigations: the person confirms every install and update after seeing name, version, author and hash; nothing updates by itself; a changed file is distrusted.
- Installing / removing is refused for scripts, plugins, apps (`_automated_depth`) and the `market` command is also open to visitors of a shared host (needs `host_user_plugins = sandbox`): what a visitor installs runs in the plugin sandbox, except an Official plugin without `"sandbox": true`, which runs unsandboxed like for a local user. Because a visitor can write their own `.market.json`, `is_trusted` in a remote session also demands that the live library list (fetched, cached 60 s) names the same file, Official, same SHA-256; a forged record or changed bytes fall back to the sandbox. Accepted risk: a compromised library repo or maintainer account would run code inside visitors' sessions; a file in the user's folder that was not installed from the library is never overwritten. In-process code that already runs as the user could write `.market.json` itself, which equals what it can already do (accepted in-process exec).
- `market.py`, `main.py`, `gui.py`, `config.cf` changed: an administrator must run `boot seal`. Tests: `security_tests/market_test.py` (fake library, no network).


**Host dashboard (`host dashboard`, Settings > Hosting > Dashboard).** A read-only summary (sessions, storage per account against the limits, accounts about to expire, the last 24 hours of the log, messages waiting, approved plugins, backups). It only reads files, so it works while the host runs as the systemd service. It is deliberately not a browser app: a web page that manages the host would make every administrator password a remote key to it, and the design keeps administration at the local keyboard.

- `main.py`, `host.py`, `gui.py`, `webdesk.py`, `config.cf`, `hosting.cf` changed and `backup.py`, `sandbox.py` are new boot code: an administrator must run `boot seal` (locally and on the VPS as `claude`). The systemd unit gained `ReadWritePaths=... -/home/claude/terminalos/backups` (create the folder as `claude`, then `daemon-reload` and restart).

**Unused accounts (`host_expire_days`).** Removes abandoned accounts so they do not occupy places. Administrators, connected users and (for the first run) everybody's first sighting are protected; data moves to `home/.expired/` unless `host_expire_keep = false`; messages are deleted so a new person with the same name cannot read them.

**Messenger port.** Messages between hosts have their own listener, `chat_port` (default 2381, 0 = share the browser port): `HostServer` opens it with `host start` when `chat_federation` is on, and `webdesk.serve_chat_connection` answers ONLY `/federation/message|open|verify` (everything else 404, other methods 405; no page, no WebSocket, no sessions). With `chat_port` set the browser port answers 404 for `/federation/*`, so the public site has one narrow messenger surface. It uses the same `client_addr` (nginx `X-Real-IP` with `host_trust_proxy`), the same HMAC / call-back checks and rate limits as before. nginx sends `/federation/` to it (`deploy/nginx-pyterminal.conf`, `deploy/root_chat_port.sh`); the port stays on 127.0.0.1.

**Open messaging between any hosts (`chat_open`).** Hosts need no pairing: identity is a public domain name proved by TLS. The sender POSTs `/federation/open` (id, from, to, text, its host name); the receiver believes the claimed host only after a call back `GET /federation/verify` to `https://<that domain>` (system trust store, certificate checked for the name) in which that host confirms it has exactly that message (SHA-256 of id/from/to/text) still waiting in its outbox; a forged claim, a changed text and a replay all fail because the real host will not vouch for them. Both directions only connect to addresses that resolve to public global IPs on port 443 (`public_address`: any private, loopback, link-local, multicast, reserved or unspecified answer refuses the whole name; bare IPs and non-domains are refused), so messages cannot be used to reach internal machines (SSRF) and the call back cannot be pointed at one. Abuse limits: unknown users are refused before any call back, per-host (`chat_open_rate`) and global (`chat_open_rate_global`) message rates, 20 bad requests a minute per address, users can block `user@host`, `chat_open = false` switches it off (the port then answers 404). Honest limits: anyone with a domain and a certificate can message your users (spam is limited, not prevented); a host without a public domain name and valid HTTPS cannot send or receive open messages; the receiver's address is visible to the sender's host through the call back; open mode adds no secrecy beyond TLS. `main.py`, `chat.py`, `webdesk.py`, `hosting.cf` changed: `boot seal`.

**Visitors make their own accounts (`host_register`) and Messages in the browser desktop.** `Terminal.remote_register` (used by the browser page and the text login) refuses unless `host_register` is on and an account already exists, needs a password of 8-200 characters, stops at `host_max_accounts`, limits tries to `host_register_per_hour` per address (the host passes the real visitor address to the visitor's process as `TERMINALOS_PEER`; a small locked file `home/.host_registrations.json` is shared by all visitor processes) and builds no Python environment (`create_account(venv=False)`). Accounts made this way are standard users. A taken name is reported (inherent to registering), which is why the per-address limit counts every try. The browser Messages app uses the same `ChatStore` as `chat`: the page names only a conversation and a text; the visitor's own process validates the address, uses the logged-in user as sender, and the rate limit, cleaning and size limits of the messenger apply. Message text is shown with textContent. `main.py`, `host.py`, `webdesk.py`, `hosting.cf` changed: `boot seal`.

**Running as a server (`main.py --serve`, `host_trust_proxy`, `deploy/`).** `--serve` starts the host with nobody logged in, for systemd; it asks no password because whoever can run it already controls the files, it refuses on a system with no accounts, and it never listens beyond this computer and never without a reverse proxy for TLS. With `host_trust_proxy = true` the visitor's address is taken from `X-Real-IP` only when the TCP peer is loopback (nginx overwrites the header; a header from anyone else, or one that is not an IP address, is ignored), so the per-address limit and the failed-login ban count real visitors, not the proxy. The suggested systemd unit runs as an unprivileged user with `MemoryMax`, `TasksMax`, `ProtectSystem=strict` (only `home/` writable), `NoNewPrivileges`. The nginx site rate-limits requests and connections per address. `deploy/root_setup.sh` also shortens SSH's login grace time, tries and unauthenticated connections, rate-limits port 22 in ufw, caps the system journal and can switch SSH passwords off once a key works. `main.py`, `webdesk.py`, `hosting.cf` changed: `boot seal`.

**Browser in the browser desktop.** The web desktop's Browser app does not fetch pages on the host: it sets the visitor's own browser to show an http(s) address (no credentials in the address) in an iframe with the `sandbox` attribute and `referrerpolicy=no-referrer`, or opens a new tab with `noopener`. The host's CSP gained `frame-src https: http:` (framed pages are cross-origin, so they cannot read or script the desktop page). Nothing on the host's network can be reached through it (no SSRF) and it costs the host no memory. `webdesk.py` changed: `boot seal`.

**Account names cannot be guessed (login screen, `verify_password`).** A name that does not exist now costs the same work as a real one (a dummy hash is checked), is counted and locked after `login_max_failures` tries like a real account, and gives the identical message ("Authentication failed." / "Too many failed attempts..."), so neither the text, the browser nor the desktop login reveals which accounts exist (before, only real names could show the lockout message). New setting `login_hide_users` (config.cf, default false): the desktop login screen then shows no account avatars; the person types the user name and the password, a wrong try clears the name, and "New User..." is not offered while accounts exist. The browser and text logins never list accounts. `main.py`, `gui.py` and `config.cf` changed: `boot seal`.

**Messenger (`chat.py`) and `hosting.cf`.**
- `hosting.cf` (sealed like `config.cf`, in `BOOT_CODE_FILES`) now holds every hosting, browser-desktop and messenger setting, including every size and rate limit that used to be a constant (text line, ban/login times, visitor CPU / file / open-file limits, browser text / upload / picture / list sizes). The `config` command and Settings > Config write each key into the right file; a hosting key found in `config.cf` is reported and ignored. `chat.py` is sealed code too (and in `harden.sh`).
- Messages are stored in `home/.chat/<user>.jsonl` (mode 0600, directory 0700), outside every user's own folder, so the folder boundary stops any user or visitor from reading, forging or deleting messages with the file commands (tested). Text only: control characters, escape sequences and bidirectional-override characters are removed on send and on receive; length, line count, per-minute rate and stored size are limited by `hosting.cf`. Only real accounts send; the sender is always the logged-in user; a script or plugin cannot send (`chat` refuses automated callers), it can only read. Blocking is per user.
- Between hosts: administrators pair hosts with `host peer add` (own-password re-auth, secrets in `home/.host_peers.json`, mode 0600). Delivery is `POST /federation/message` on the browser port: HMAC-SHA256 over method, path, sender host name, timestamp, a one-time nonce and the body hash; the answer is signed too. Replays (nonce reuse, +-5 minute window), wrong secrets, unknown hosts, tampered bodies, oversized bodies, unknown or blocked users, retries of one message id and floods (per paired host and per address, with a 429 after 20 bad requests a minute) are refused or ignored; a forged "ok" is not taken as delivery. The port answers 404 unless `chat_federation = true`. A host never learns a secret from a request, and a request cannot use a reply signature (separate prefix).
- Limits you should know: a paired host is trusted to say which of its users wrote a message (like mail between trusted servers); without `--tls` the text is readable on the network (the signature gives integrity and authenticity, not secrecy); the replay cache is in memory (a restart of the host forgets nonces, the timestamp window still applies); delivery needs both hosts running; outgoing connections are only made to addresses an administrator entered.
- `main.py`, `host.py`, `webdesk.py`, `chat.py`, `gui.py`, `config.cf` and `hosting.cf` changed: an administrator must run `boot seal`.

**Installer, live session, factory reset, recovery.** `installer.py` (text and desktop front ends on one `Installer` class) runs on a system with no accounts and creates the first account (the default administrator), optionally a custom root password (the built-in challenge stays unless chosen), settings in `config.cf`, optional software from `optional/`, then seals Boot Guard (the installer is the one place besides `boot seal` that seals the code). "Try TerminalOS" (`Terminal.enter_live_mode`) switches the Terminal into a temporary folder with a `guest` administrator; it is only possible while nothing is installed, has no `pip`, `host` or `factory`, and is deleted on leave. `factory reset` (default administrator or root only, own password plus the typed word RESET, never from a script, never through `sudo`) moves `home/` to `home.backup-<time>`; nothing is deleted. The recovery menu (text start and desktop login screen) shows Boot Guard alerts and lets an administrator re-seal after authenticating. `host.py`, `installer.py` and `optional/` are now part of what Boot Guard fingerprints (`host.py`, `installer.py`) and `harden.sh` locks. `main.py`, `gui.py`, `host.py`, `installer.py` and `config.cf` changed: an administrator must run `boot seal`.

**Change note: sound in the Browser.** Chrome is no longer started with `--mute-audio` (it was already `--headless=new`, the mode that can play audio); the browser's autoplay policy is left at its default, so a page still needs a click to start sound. Sound goes from the engine's process straight to the system audio output; nothing audio-related passes through Python or Tk. The Browser's speaker button mutes with a small script injected into every new document (`MUTE_HOOK`: it sets `muted` on `<video>` / `<audio>` and only un-mutes what it muted); it is a convenience, not a security control, and Web Audio that does not use media elements is not covered. `gui.py` changed: an administrator must run `boot seal`.

## Change note: the update system (`update`, updater.py)

- `update` reads the newest commit of the `main` branch of `Andraniksuper/PyTerminal` (commit API, raw `main.py` for `VERSION`, raw `CHANGELOG.md`, the compare API for the change list) and shows what's new before anything is installed. Host and repository are constants in the sealed `updater.py`; only api.github.com, github.com, codeload.github.com and *.githubusercontent.com are contacted, over HTTPS with certificate checks, redirects only between those hosts (at most 4), downloads size-capped. The commit id is validated as 40 hex characters before it goes into any URL.
- `update install` is for administrators at the keyboard (own password, typed `y`); it is refused for scripts, plugins, apps and remote sessions (`update` is in `REMOTE_BLOCKED`). It downloads GitHub's archive of that exact commit; every kept file must equal the blob Git recorded in the commit's tree (blob SHA-1 from the tree API); links and submodules are refused.
- Every zip member is checked before anything is written: no `..`, absolute or backslash names, no links or special files, size and count caps, `main.py` at the top whose `VERSION` equals the announced one. `home/`, `backups/`, `venv/`, `testing/`, `plugins-repo/` and dot files are never written; `config.cf` / `hosting.cf` are never overwritten. Replaced files are copied to `backups/update-<old>-<time>/` (0700) first and restored if any step fails.
- Boot Guard: after a successful update the administrator's password also re-seals the new program files, but only when Boot Guard was clean before the update; otherwise the seal is left alone and `boot seal` is requested.
- Accepted trust decision: whoever controls the GitHub account or can push to `main` there can ship code that an administrator then installs (and the automatic re-seal makes that code the new baseline). The tree check protects against corrupted or swapped downloads, not against a compromised account.

### Change note: `chat_hostname` (hidden public domain of the messenger)
- Open messaging needs the host's public domain, but the user wants the short `host_name` (`andrahost`) kept everywhere in the system. New hosting.cf setting `chat_hostname` (domain or IP): used only on the wire (open messages carry it as the claimed host; the receiver verifies it over HTTPS) and for recognising addresses that mean this very host (`Terminal.is_own_host`). It is never printed: `config list` shows `(set)`, `.boot_log` records `(hidden)`, errors and statuses name the setting, not the value; `config get chat_hostname` and Settings > Config are the only places that show it. The receiving host necessarily sees it as the sender's address. An IP is accepted but open messaging still needs a domain (HTTPS certificate).
