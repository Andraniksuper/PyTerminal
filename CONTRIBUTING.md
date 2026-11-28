# Contributing

1. Fork, make a branch, change one thing.
2. Run the tests that match what you touched (see the list in `CLAUDE.md`); each prints `N checks, M failed` and must say `0 failed`.
3. Keep the rules in `CLAUDE.md`: standard library only, Python 3.9 compatible, no hard-coded limits (add a key to `hosting.cf` /
   `config.cf`), new project files go into `BOOT_CODE_FILES` and the test copy lists.
4. Open a pull request and say what you ran.

Plugins do not go here: publish them in the **PyTerminal-plugins** repository.
