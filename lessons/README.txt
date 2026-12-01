Lessons for TerminalOS ("lesson" command)
=========================================
A lesson is one .txt file in this folder. Lines:

  title: <name>          shown in the list
  about: <one sentence>
  step: <what to do>     one step; the checks after it decide when it is done
  check: <test>          dir <path> | exists <path> | contains <path> <text> | lines <path> <minimum number> |
                         shared-contains-any <text>

Paths are inside the person's own folder (or ~shared). Checks only LOOK at files; a lesson never runs anything.
