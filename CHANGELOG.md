# Changelog

`update` reads this file from GitHub and shows the sections newer than your version before anything is installed.
Newest first; every section starts with `## <version>`.

## 1.02 - 2026-11-29
- Updates now come from the project's source code on GitHub (the main branch), not from releases. `update` shows what's new (this list and the commit messages since your last update) before you install; every file is checked against what Git recorded for that commit.
- New setting `chat_hostname` (Settings > Config, `config set chat_hostname <domain>`): the public domain name or IP used for open messaging between hosts. It is hidden everywhere in the system and shown only by `config get chat_hostname` and in Settings > Config, so `host_name` can stay a short name such as `andrahost`.
- Messages that name this host by its `chat_hostname` are treated as local.

## 1.01 - 2026-11-28
- The messenger between hosts has its own port (`chat_port`, default 2381); the browser port no longer answers `/federation/*` while it is set, and messaging works with `host_web = false`. `deploy/root_chat_port.sh` adds the nginx route.
- New Doom app (Tk and browser desktop) next to the `doom` command.
- `update` and the Marketplace in the browser desktop.
