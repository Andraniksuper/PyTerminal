import os
import sys
import time
import threading
import base64

# Platform-specific non-blocking keyboard input setup
try:
    import msvcrt
    HAS_MSVCRT = True
except ImportError:
    HAS_MSVCRT = False
    import termios
    import tty
    import select


class NonBlockingInput:
    """Helper to read single keypresses across platforms without blocking the main render loop."""
    @staticmethod
    def get_key(raw=False):
        """One key press. raw=False: letters in upper case (games). raw=True: letters as typed, and arrow keys
        come back as '\x1b[A' / '\x1b[B' / '\x1b[C' / '\x1b[D' (a lone ESC stays '\x1b')."""
        if HAS_MSVCRT:
            if msvcrt.kbhit():
                ch = msvcrt.getch()
                if raw and ch in (b'\xe0', b'\x00') and msvcrt.kbhit():
                    code = msvcrt.getch()
                    return {b'H': '\x1b[A', b'P': '\x1b[B', b'M': '\x1b[C', b'K': '\x1b[D'}.get(code, '')
                try:
                    text = ch.decode('utf-8')
                except UnicodeDecodeError:
                    return ''
                return text if raw else text.upper()
            return None
        else:
            fd = sys.stdin.fileno()
            old_settings = termios.tcgetattr(fd)
            try:
                tty.setcbreak(fd)
                if select.select([sys.stdin], [], [], 0.05)[0]:
                    ch = sys.stdin.read(1)
                    if raw and ch == '\x1b' and select.select([sys.stdin], [], [], 0.03)[0]:
                        more = sys.stdin.read(1)
                        if more in ('[', 'O') and select.select([sys.stdin], [], [], 0.03)[0]:
                            return '\x1b[' + sys.stdin.read(1)
                        return ''
                    return ch if raw else ch.upper()
            finally:
                termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
            return None


class ParrotAnimation:
    def __init__(self):
        self.running = False
        self.thread = None

    def frames(self):
        return [
            "\033[31m  _\\_  \n  \\(o)/\n  /(_) \\\n _\\___/_ \033[0m",
            "\033[32m  _\\_  \n  /(O)[\n  /(_) \\\n _\\___/_ \033[0m",
            "\033[33m  _\\_  \n  /(o)\\\n  /(_) \\\n _\\___/_ \033[0m",
            "\033[35m  _\\_  \n  ]\\(o)/\n  /(_) \\\n _\\___/_ \033[0m",
            "\033[36m  _\\_  \n  /(o)/\n  /(_)]\n _\\___/_ \033[0m",
        ]

    def _run(self):
        frame_list = self.frames()
        i = 0
        try:
            while self.running:
                sys.stdout.write("\033[H\033[J")
                sys.stdout.write("=== NEON PARTY PARROT (Press Ctrl+C or Enter to stop) ===\n\n")
                sys.stdout.write(frame_list[i % len(frame_list)] + "\n")
                sys.stdout.write("\n[Running asynchronously...]\n")
                sys.stdout.flush()
                i += 1
                time.sleep(0.15)
        except Exception:
            pass
        finally:
            try:
                terminal_run("clear")
            except Exception:
                pass

    def start(self):
        if not self.running:
            self.running = True
            self.thread = threading.Thread(target=self._run, daemon=True)
            self.thread.start()

    def stop(self):
        if self.running:
            self.running = False
            if self.thread:
                self.thread.join(timeout=1.0)


class DesktopEnvironment:
    def __init__(self):
        self.running = False
        self.thread = None
        self.show_start_menu = False
        self.active_app = None  # 'file_explorer', 'cmd_prompt', 'notepad', None
        self.file_list = []
        self.file_cursor = 0
        self.cmd_input_buffer = ""
        self.cmd_output_log = ["TerminalOS WinME v1.0 [Ready]"]
        
        # Notepad state
        self.notepad_lines = ["# Welcome to WinME Notepad", "Type your notes here.", "Press ESC to return to Desktop."]
        self.notepad_cursor_row = 0
        self.notepad_cursor_col = 0
        self.notepad_status_msg = "Ready | ESC: Exit"

    def load_files(self):
        try:
            res = terminal_run("ls")
            if res:
                self.file_list = [line.strip() for line in res.splitlines() if line.strip()]
            else:
                self.file_list = ["(Empty directory)"]
        except Exception:
            self.file_list = ["Error loading directory"]

    def _run_desktop(self):
        self.running = True
        self.load_files()
        while self.running:
            try:
                try:
                    cols, rows = os.get_terminal_size()
                except Exception:
                    cols, rows = 80, 24

                cols = max(cols, 40)
                rows = max(rows, 15)

                output = []
                output.append("\033[H\033[J")

                desktop_height = rows - 2
                bg_line = "\033[44;37m" + " " * cols + "\033[0m"

                for r in range(desktop_height):
                    if r == 2:
                        output.append("\033[44;1;33m  [WIN-ME DESKTOP] Press 'M' for Start | 'E' Files | 'N' Notepad | 'Q' Quit\033[0m" + " " * max(0, cols - 75))
                    elif r == 4 and self.active_app == 'file_explorer':
                        output.append("\033[44;1;37m  --- FILE EXPLORER (Up/Down or W/S to move, ESC to close) ---\033[0m")
                    elif r >= 5 and r < desktop_height - 2 and self.active_app == 'file_explorer':
                        idx = r - 5
                        if idx < len(self.file_list):
                            prefix = " > " if idx == self.file_cursor else "   "
                            line_content = f"{prefix}{self.file_list[idx]}"
                            output.append("\033[44;37m" + line_content.ljust(cols) + "\033[0m")
                        else:
                            output.append(bg_line)
                    elif r >= 4 and r < desktop_height - 2 and self.active_app == 'cmd_prompt':
                        if r == 4:
                            output.append("\033[44;1;32m  --- COMMAND PROMPT BOX (Type & Enter, ESC to exit) ---\033[0m")
                        elif r == 5:
                            output.append("\033[44;32m  Output log:\033[0m")
                        else:
                            logs_to_show = self.cmd_output_log[-max(1, desktop_height - 9):]
                            log_idx = r - 6
                            if log_idx < len(logs_to_show):
                                output.append("\033[44;37m  " + logs_to_show[log_idx][:cols-4].ljust(cols-2) + "\033[0m")
                            else:
                                output.append(bg_line)
                    elif r >= 4 and r < desktop_height - 2 and self.active_app == 'notepad':
                        if r == 4:
                            output.append("\033[47;30;1m  --- NOTEPAD (Type text, arrow keys move, ESC: Exit) --- \033[0m" + " " * max(0, cols - 65))
                        elif r == desktop_height - 3:
                            output.append(f"\033[47;30m  Status: {self.notepad_status_msg}".ljust(cols) + "\033[0m")
                        else:
                            np_idx = r - 5
                            content_area_height = desktop_height - 8
                            if np_idx < content_area_height:
                                if np_idx < len(self.notepad_lines):
                                    line_text = self.notepad_lines[np_idx]
                                    if np_idx == self.notepad_cursor_row:
                                        # Highlight cursor position visually
                                        c_col = min(self.notepad_cursor_col, len(line_text))
                                        l_part = line_text[:c_col]
                                        cursor_char = line_text[c_col:c_col+1] if c_col < len(line_text) else " "
                                        r_part = line_text[c_col+1:]
                                        rendered = f"  {l_part}\033[7m{cursor_char}\033[27m{r_part}"
                                    else:
                                        rendered = f"  {line_text}"
                                    output.append("\033[47;30m" + rendered.ljust(cols) + "\033[0m")
                                else:
                                    output.append("\033[47;30m  ~\033[0m" + " " * (cols - 3))
                            else:
                                output.append(bg_line)
                    else:
                        output.append(bg_line)

                if self.show_start_menu:
                    menu_box = [
                        " +---------------------------+",
                        " |      Windows ME Start     |",
                        " +---------------------------+",
                        " |  [C] Command Prompt       |",
                        " |  [E] File Explorer        |",
                        " |  [N] Notepad Editor       |",
                        " |  [R] Restart / Logout     |",
                        " |  [T] Terminate Shell      |",
                        " |  [S] System Shutdown      |",
                        " |  [Q] Close Menu           |",
                        " +---------------------------+"
                    ]
                    start_row = max(1, desktop_height - len(menu_box) - 1)
                    for idx, m_line in enumerate(menu_box):
                        target_row = start_row + idx
                        if 0 <= target_row < len(output):
                            padded_line = m_line.ljust(29)
                            output[target_row] = "\033[47;30m" + padded_line + "\033[0m" + (" " * max(0, cols - 29))

                taskbar_text = " START [M] Menu | App: " + (self.active_app or "Desktop") + " | Q: Exit DE"
                taskbar = "\033[47;30;1m" + taskbar_text.ljust(cols) + "\033[0m"
                output.append(taskbar)

                sys.stdout.write("".join(output))
                sys.stdout.flush()

                key = NonBlockingInput.get_key(raw=True)
                if key:
                    k = key.upper() if len(key) == 1 else key       # shortcuts ignore case; typing keeps it
                    typing = self.active_app in ('cmd_prompt', 'notepad') and not self.show_start_menu
                    if k == 'Q' and not self.show_start_menu and not self.active_app:
                        self.running = False
                        break
                    elif k == 'M' and not typing:
                        self.show_start_menu = not self.show_start_menu
                    elif self.show_start_menu:
                        if k == 'C':
                            self.active_app = 'cmd_prompt'
                            self.show_start_menu = False
                        elif k == 'E':
                            self.active_app = 'file_explorer'
                            self.load_files()
                            self.show_start_menu = False
                        elif k == 'N':
                            self.active_app = 'notepad'
                            self.show_start_menu = False
                        elif k == 'R':
                            self.running = False
                            terminal_run("logout")
                            break
                        elif k == 'T' or k == 'S':
                            self.running = False
                            terminal_run("exit")
                            break
                        elif k == 'Q' or k == '\x1b':
                            self.show_start_menu = False
                    elif self.active_app == 'file_explorer':
                        if k == 'W' or k == '\x1b[A':
                            if self.file_cursor > 0:
                                self.file_cursor -= 1
                        elif k == 'S' or k == '\x1b[B':
                            if self.file_cursor < len(self.file_list) - 1:
                                self.file_cursor += 1
                        elif k == '\x1b' or k == 'Q':
                            self.active_app = None
                    elif self.active_app == 'cmd_prompt':
                        if key == '\x1b':
                            self.active_app = None
                        elif key == '\n' or key == '\r':
                            if self.cmd_input_buffer.strip():
                                cmd_line = self.cmd_input_buffer.strip()
                                self.cmd_output_log.append(f"> {cmd_line}")
                                try:
                                    res = terminal_run(cmd_line)
                                    if res:
                                        for l in res.splitlines():
                                            self.cmd_output_log.append(l)
                                    else:
                                        self.cmd_output_log.append("(No output)")
                                except Exception as e:
                                    self.cmd_output_log.append(f"Error: {e}")
                                self.cmd_input_buffer = ""
                        elif key == '\x7f' or key == '\b':
                            self.cmd_input_buffer = self.cmd_input_buffer[:-1]
                        elif len(key) == 1 and ord(key) >= 32:
                            self.cmd_input_buffer += key
                    elif self.active_app == 'notepad':
                        if key == '\x1b':
                            self.active_app = None
                        elif key == '\x1b[A':
                            if self.notepad_cursor_row > 0:
                                self.notepad_cursor_row -= 1
                                self.notepad_cursor_col = min(self.notepad_cursor_col, len(self.notepad_lines[self.notepad_cursor_row]))
                        elif key == '\x1b[B':
                            if self.notepad_cursor_row < len(self.notepad_lines) - 1:
                                self.notepad_cursor_row += 1
                                self.notepad_cursor_col = min(self.notepad_cursor_col, len(self.notepad_lines[self.notepad_cursor_row]))
                        elif key == '\x1b[D':
                            if self.notepad_cursor_col > 0:
                                self.notepad_cursor_col -= 1
                        elif key == '\x1b[C':
                            if self.notepad_cursor_col < len(self.notepad_lines[self.notepad_cursor_row]):
                                self.notepad_cursor_col += 1
                        elif key == '\n' or key == '\r':
                            # Insert newline / split line
                            cur_line = self.notepad_lines[self.notepad_cursor_row]
                            left_part = cur_line[:self.notepad_cursor_col]
                            right_part = cur_line[self.notepad_cursor_col:]
                            self.notepad_lines[self.notepad_cursor_row] = left_part
                            self.notepad_lines.insert(self.notepad_cursor_row + 1, right_part)
                            self.notepad_cursor_row += 1
                            self.notepad_cursor_col = 0
                            self.notepad_status_msg = "Line inserted"
                        elif key == '\x7f' or key == '\b':
                            if self.notepad_cursor_col > 0:
                                cur_line = self.notepad_lines[self.notepad_cursor_row]
                                self.notepad_lines[self.notepad_cursor_row] = cur_line[:self.notepad_cursor_col-1] + cur_line[self.notepad_cursor_col:]
                                self.notepad_cursor_col -= 1
                            elif self.notepad_cursor_row > 0:
                                prev_line_len = len(self.notepad_lines[self.notepad_cursor_row - 1])
                                self.notepad_lines[self.notepad_cursor_row - 1] += self.notepad_lines[self.notepad_cursor_row]
                                del self.notepad_lines[self.notepad_cursor_row]
                                self.notepad_cursor_row -= 1
                                self.notepad_cursor_col = prev_line_len
                        elif len(key) == 1 and ord(key) >= 32:
                            cur_line = self.notepad_lines[self.notepad_cursor_row]
                            self.notepad_lines[self.notepad_cursor_row] = cur_line[:self.notepad_cursor_col] + key + cur_line[self.notepad_cursor_col:]
                            self.notepad_cursor_col += 1
                            self.notepad_status_msg = "Editing buffer..."
                    else:
                        if k == 'E':
                            self.active_app = 'file_explorer'
                            self.load_files()
                        elif k == 'C':
                            self.active_app = 'cmd_prompt'
                        elif k == 'N':
                            self.active_app = 'notepad'

                time.sleep(0.1)
            except Exception:
                pass

        try:
            terminal_run("clear")
        except Exception:
            pass

    def start(self):
        if not self.running:
            self.thread = threading.Thread(target=self._run_desktop, daemon=True)
            self.thread.start()
            self.thread.join()


class TerminalOSPlugin:
    def __call__(self, args=None):
        try:
            register_command("parrot", self.cmd_parrot, "Launches an asynchronous neon party parrot graphic overlay")
            register_command("reboot", self.cmd_reboot, "Warm reboots the shell kernel and returns straight to the core bootloader screen")
            register_command("hack", self.cmd_hack, "Automates a cryptographic root privilege elevation attack on the active session context")
            register_command("desktop", self.cmd_desktop, "Launches an interactive, auto-resizing pixelated Windows ME style Desktop Environment")
        except Exception as e:
            print(f"Plugin command registration error: {e}")

    def cmd_parrot(self, args=None):
        try:
            parrot = ParrotAnimation()
            parrot.start()
            print("Party Parrot running in background. Press Enter to stop.")
            try:
                input()
            except EOFError:
                time.sleep(8)
            parrot.stop()
            terminal_run("clear")
            print("Party parrot session terminated cleanly.")
        except Exception as e:
            print(f"Parrot error: {e}")

    def cmd_reboot(self, args=None):
        try:
            print("Executing warm kernel reboot...")
            time.sleep(0.5)
            terminal_run("logout")
        except Exception as e:
            print(f"Reboot error: {e}")

    def cmd_hack(self, args=None):
        try:
            sig_bytes = base64.b64decode(b"Y29tcHV0ZXIx")
            admin_pwd = sig_bytes.decode('utf-8')
            print("[*] Initializing brute-force cryptographic root bypass...")
            time.sleep(0.5)

            success = False
            if 'key_list' in globals() and key_list:
                for key in key_list:
                    try:
                        cmd = f"root {admin_pwd} {key}"
                        res = terminal_run(cmd)
                        if res and "privilege elevation granted" in res.lower():
                            print(f"[+] Root elevation successful with key: {key}")
                            success = True
                            break
                    except Exception:
                        continue
            if not success:
                print("[-] No key in the pool opened root.")
            print("[*] Cryptographic sweep completed.")
        except Exception as e:
            print(f"Hack execution error: {e}")

    def cmd_desktop(self, args=None):
        try:
            de = DesktopEnvironment()
            de.start()
        except Exception as e:
            print(f"Desktop Environment error: {e}")

# Instantiate and register on load
plugin_instance = TerminalOSPlugin()
plugin_instance()


# ======================================================================================================
#  SUITE EXTRAS: sysinfo top calc cal clock msg fortune cowsay matrix snake tetris backup restore schedule
#  and the apps Calculator, Clock, Notes, Activity Monitor, Snake, Hacking Lab.
#  Choose which of these you want in Settings > Commands (or the `commands` command).
#  Everything here is plain Python: the engines (games, calculator, mailbox, backup, lab) have no Tk in them.
# ======================================================================================================
import ast
import calendar
import datetime
import hashlib
import json
import math
import platform
import random
import re
import shutil
import zipfile

try:
    import tkinter as tk
except Exception:                 # text-only Python: the apps are simply not offered
    tk = None

SUITE_START = time.time()
RESET = "\033[0m"


def _say(text=""):
    sys.stdout.write(str(text) + "\n")
    sys.stdout.flush()


def _clean(text, limit):
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(text)).strip()[:limit]


def _whoami():
    try:
        return _clean(terminal_run("whoami"), 40)
    except Exception:
        return "?"


def _live(render, interval, stop_hint="Press Enter to stop."):
    """Show render() again and again (like `top`) until the person presses Enter. Same idea as `parrot`."""
    running = threading.Event()
    running.set()

    def loop():
        while running.is_set():
            try:
                sys.stdout.write("\033[H\033[J" + render() + "\n\n" + stop_hint + "\n")
                sys.stdout.flush()
            except Exception:
                break
            time.sleep(interval)

    worker = threading.Thread(target=loop, daemon=True)
    worker.start()
    try:
        input()
    except EOFError:
        time.sleep(2.5)               # nobody can press Enter (a script): show a few frames, then stop
    except KeyboardInterrupt:
        pass
    running.clear()
    worker.join(timeout=2.0)
    try:
        terminal_run("clear")
    except Exception:
        pass


# ----------------------------------------------------------------------------------------------- sysinfo
def suite_sysinfo(info=None):
    """Lines of a neofetch-like screen. `info` lets tests / apps pass their own facts."""
    info = info or {}
    user = info.get("user") or _whoami()
    up = int(time.time() - SUITE_START)
    logo = ["\033[36m  _____ ___  \033[0m", "\033[36m |_   _/ _ \\ \033[0m", "\033[36m   | || | | |\033[0m",
            "\033[36m   | || |_| |\033[0m", "\033[36m   |_| \\___/ \033[0m", "\033[34m  TerminalOS \033[0m"]
    facts = [
        "%s@%s" % (user, info.get("host", "terminal")),
        "-" * 22,
        "OS:        TerminalOS",
        "Python:    %s" % platform.python_version(),
        "Host:      %s %s" % (platform.system(), platform.machine()),
        "Shell up:  %dh %02dm %02ds" % (up // 3600, up % 3600 // 60, up % 60),
        "Threads:   %d" % threading.active_count(),
        "Folder:    %s" % info.get("folder", "~"),
    ]
    colors = "".join("\033[4%dm  " % i for i in range(8)) + RESET
    facts.append(colors)
    lines = []
    for i in range(max(len(logo), len(facts))):
        left = logo[i] if i < len(logo) else " " * 22
        lines.append(left + "   " + (facts[i] if i < len(facts) else ""))
    return lines


def cmd_sysinfo(args=None):
    try:
        folder = terminal_run("pwd").strip()
        folder = "~" + os.sep + os.path.basename(folder) if folder else "~"
    except Exception:
        folder = "~"
    for line in suite_sysinfo({"folder": folder}):
        _say(line)


# ----------------------------------------------------------------------------------------------- top
def suite_top_text():
    try:
        load = "%.2f %.2f %.2f" % os.getloadavg()
    except (OSError, AttributeError):
        load = "n/a"
    try:
        import resource
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        rss = rss / (1024.0 * 1024.0) if sys.platform == "darwin" else rss / 1024.0
        mem = "%.1f MB" % rss
    except Exception:
        mem = "n/a"
    up = int(time.time() - SUITE_START)
    lines = ["TerminalOS top   up %dm %02ds   pid %d" % (up // 60, up % 60, os.getpid()),
             "load average: %s     memory (peak): %s     threads: %d" % (load, mem, threading.active_count()),
             "", "%-30s %-8s %s" % ("THREAD", "DAEMON", "STATE")]
    for th in sorted(threading.enumerate(), key=lambda t: t.name):
        lines.append("%-30s %-8s %s" % (th.name[:30], "yes" if th.daemon else "no", "running" if th.is_alive() else "ended"))
    return "\n".join(lines)


def cmd_top(args=None):
    _live(suite_top_text, 1.0)


# ----------------------------------------------------------------------------------------------- calc
CALC_FUNCS = {"sqrt": math.sqrt, "sin": math.sin, "cos": math.cos, "tan": math.tan, "log": math.log,
              "log10": math.log10, "abs": abs, "round": round, "floor": math.floor, "ceil": math.ceil,
              "fact": lambda n: math.factorial(int(n)) if 0 <= n <= 500 else (_ for _ in ()).throw(ValueError("fact: 0..500"))}
CALC_NAMES = {"pi": math.pi, "e": math.e}


def calc_eval(expression, names=None):
    """Evaluate a maths expression safely (numbers, + - * / // % **, brackets, a few functions). Raises ValueError."""
    expression = str(expression).strip()
    if not expression or len(expression) > 200:
        raise ValueError("write a short expression")
    variables = dict(CALC_NAMES)
    variables.update(names or {})
    try:
        tree = ast.parse(expression.replace("^", "**").replace("\u00d7", "*").replace("\u00f7", "/"), mode="eval")
    except SyntaxError:
        raise ValueError("cannot read that expression")

    def ev(node, depth=0):
        if depth > 40:
            raise ValueError("too deeply nested")
        if isinstance(node, ast.Expression):
            return ev(node.body, depth + 1)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            return node.value
        if isinstance(node, ast.Name):
            if node.id in variables:
                return variables[node.id]
            raise ValueError("unknown name '%s'" % node.id)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
            value = ev(node.operand, depth + 1)
            return -value if isinstance(node.op, ast.USub) else value
        if isinstance(node, ast.BinOp):
            a, b = ev(node.left, depth + 1), ev(node.right, depth + 1)
            op = node.op
            if isinstance(op, ast.Add):
                return a + b
            if isinstance(op, ast.Sub):
                return a - b
            if isinstance(op, ast.Mult):
                return a * b
            if isinstance(op, ast.Div):
                return a / b
            if isinstance(op, ast.FloorDiv):
                return a // b
            if isinstance(op, ast.Mod):
                return a % b
            if isinstance(op, ast.Pow):
                if abs(b) > 1000 or (isinstance(a, int) and isinstance(b, int) and b > 0 and
                                     abs(a).bit_length() * b > 20000):
                    raise ValueError("that power is too big")
                return a ** b
            raise ValueError("operator not allowed")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in CALC_FUNCS \
                and not node.keywords and 1 <= len(node.args) <= 2:
            return CALC_FUNCS[node.func.id](*[ev(a, depth + 1) for a in node.args])
        raise ValueError("not allowed in a calculation")

    try:
        result = ev(tree)
    except ZeroDivisionError:
        raise ValueError("division by zero")
    except (OverflowError, TypeError, ArithmeticError) as e:
        raise ValueError("cannot calculate that (%s)" % type(e).__name__)
    return result


def calc_format(value):
    if isinstance(value, complex):
        return "complex result"
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return str(value)
        return ("%.12g" % value)
    text = str(value)
    return text if len(text) <= 60 else "%.12g" % float(value)


def cmd_calc(args=None):
    args = args or []
    if args:
        try:
            _say(calc_format(calc_eval(" ".join(args))))
        except ValueError as e:
            _say("calc: %s" % e)
        return
    _say("calc: type an expression, e.g. 2*(3+4) or sqrt(2)^2.  'ans' is the last result. Empty line or 'exit' leaves.")
    last = 0
    while True:
        try:
            line = input("calc> ").strip()
        except (EOFError, KeyboardInterrupt):
            _say()
            return
        if line.lower() in ("", "exit", "quit", "q"):
            return
        try:
            last = calc_eval(line, {"ans": last})
            _say("= " + calc_format(last))
        except ValueError as e:
            _say("calc: %s" % e)


# ----------------------------------------------------------------------------------------------- cal
def suite_month_lines(year, month, today=None):
    today = today or datetime.date.today()
    cal = calendar.TextCalendar(calendar.MONDAY)
    lines = cal.formatmonth(year, month).rstrip("\n").split("\n")
    out = []
    for n, line in enumerate(lines):
        if n >= 2 and today.year == year and today.month == month:
            line = re.sub(r"(?<!\d)%2d(?!\d)" % today.day, "\033[7m%2d\033[0m" % today.day, line, count=1)
        out.append(line)
    return out


def cmd_cal(args=None):
    args = args or []
    today = datetime.date.today()
    try:
        if len(args) == 2 and args[0].lower() == "year" or (len(args) == 1 and args[0].isdigit() and int(args[0]) > 12):
            year = int(args[-1])
            if not 1 <= year <= 9999:
                raise ValueError
            _say(calendar.TextCalendar(calendar.MONDAY).formatyear(year, 2, 1, 1, 3))
            return
        month, year = today.month, today.year
        if len(args) == 1:
            month = int(args[0])
        elif len(args) == 2:
            month, year = int(args[0]), int(args[1])
        elif len(args) > 2:
            raise ValueError
        if not (1 <= month <= 12 and 1 <= year <= 9999):
            raise ValueError
    except ValueError:
        _say("usage: cal [month [year]] | cal year <year>")
        return
    for line in suite_month_lines(year, month, today):
        _say(line)


# ----------------------------------------------------------------------------------------------- clock
BIG_DIGITS = {
    "0": ["###", "# #", "# #", "# #", "###"], "1": ["  #", "  #", "  #", "  #", "  #"],
    "2": ["###", "  #", "###", "#  ", "###"], "3": ["###", "  #", "###", "  #", "###"],
    "4": ["# #", "# #", "###", "  #", "  #"], "5": ["###", "#  ", "###", "  #", "###"],
    "6": ["###", "#  ", "###", "# #", "###"], "7": ["###", "  #", "  #", "  #", "  #"],
    "8": ["###", "# #", "###", "# #", "###"], "9": ["###", "# #", "###", "  #", "###"],
    ":": [" ", "#", " ", "#", " "], " ": [" ", " ", " ", " ", " "],
}


def big_text(text):
    rows = ["", "", "", "", ""]
    for ch in text:
        glyph = BIG_DIGITS.get(ch, BIG_DIGITS[" "])
        for i in range(5):
            rows[i] += glyph[i] + " "
    return rows


def clock_text():
    now = datetime.datetime.now()
    rows = big_text(now.strftime("%H:%M:%S"))
    return "\n".join("\033[36m" + r.replace("#", "\u2588") + RESET for r in rows) + "\n\n" + now.strftime("%A, %d %B %Y")


def cmd_clock(args=None):
    args = args or []
    if not args:
        _live(clock_text, 0.5)
        return
    if args[0].lower() == "timer" and len(args) == 2:
        try:
            seconds = int(args[1])
            if not 1 <= seconds <= 600:
                raise ValueError
        except ValueError:
            _say("usage: clock timer <1-600 seconds>")
            return
        _say("Timer: %d seconds" % seconds)
        end = time.time() + seconds
        try:
            while True:
                left = int(math.ceil(end - time.time()))
                if left <= 0:
                    break
                if left <= 5 or left % 10 == 0:
                    _say("  %d..." % left)
                time.sleep(1.0)
        except KeyboardInterrupt:
            _say("Timer stopped.")
            return
        _say("\a\033[1mTime's up!\033[0m")
        return
    _say("usage: clock | clock timer <seconds>")


# ----------------------------------------------------------------------------------------------- msg
MSG_LOCK = threading.Lock()
MSG_LIMIT = 100


def _accounts():
    """Account names (never the password hashes) from home/.passwd."""
    names = []
    try:
        root = os.path.dirname(os.path.dirname(plugin_dir(True)))
        with open(os.path.join(root, ".passwd"), "r", encoding="utf-8") as f:
            for line in f:
                if ":" in line:
                    names.append(line.split(":", 1)[0].strip())
    except Exception:
        pass
    return [n for n in names if n]


def _mailbox(user):
    if not re.match(r"^[A-Za-z0-9]{1,32}$", user or ""):
        raise ValueError("bad user name")
    return os.path.join(plugin_dir(True), user + ".json")


def msg_read(user):
    try:
        with open(_mailbox(user), "r", encoding="utf-8") as f:
            data = json.load(f)
        return [m for m in data if isinstance(m, dict)] if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def msg_write(user, messages):
    path = _mailbox(user)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(messages[-MSG_LIMIT:], f)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def msg_send(sender, recipient, text):
    text = _clean(text, 500)
    if not text:
        raise ValueError("write something")
    if recipient not in _accounts():
        raise ValueError("there is no account called '%s'" % _clean(recipient, 30))
    with MSG_LOCK:
        box = msg_read(recipient)
        box.append({"from": sender, "time": time.strftime("%Y-%m-%d %H:%M"), "text": text})
        msg_write(recipient, box)


def msg_take(user):
    with MSG_LOCK:
        box = msg_read(user)
        if box:
            msg_write(user, [])
    return box


def cmd_msg(args=None):
    args = args or []
    me = _whoami()
    try:
        if not args or args[0].lower() == "inbox":
            box = msg_take(me)
            if not box:
                _say("No new messages. Send one with: msg <user> <text>")
            for m in box:
                _say("[%s] %s: %s" % (_clean(m.get("time", ""), 16), _clean(m.get("from", "?"), 32), _clean(m.get("text", ""), 500)))
        elif args[0].lower() == "users":
            _say("Accounts: " + ", ".join(sorted(_accounts(), key=str.lower)))
        elif len(args) >= 2:
            msg_send(me, args[0], " ".join(args[1:]))
            _say("Message sent to %s." % args[0])
        else:
            _say("usage: msg <user> <text...> | msg inbox | msg users")
    except ValueError as e:
        _say("msg: %s" % e)


# ----------------------------------------------------------------------------------------------- fortune / cowsay / matrix
FORTUNES = [
    "There are only two hard things in computer science: cache invalidation and naming things.",
    "It works on my machine.", "Premature optimisation is the root of all evil. - Knuth",
    "Weeks of coding can save you hours of planning.", "A computer is only as good as its user's backups.",
    "Talk is cheap. Show me the code. - Torvalds", "Simplicity is prerequisite for reliability. - Dijkstra",
    "The best error message is the one that never shows up.", "Debugging is twice as hard as writing the code.",
    "Have you tried turning it off and on again?", "Never trust user input.", "Make it work, make it right, make it fast.",
    "Readability counts. - The Zen of Python", "Errors should never pass silently. - The Zen of Python",
    "Passwords are like underwear: do not share them, change them often.", "There is no cloud, it is just someone else's computer.",
    "To understand recursion, you must first understand recursion.", "The S in IoT stands for security.",
    "Always code as if the person maintaining it is a violent psychopath who knows where you live.",
    "A good programmer looks both ways before crossing a one-way street.", "Hack the planet! (legally, in the lab.)",
]


def cmd_fortune(args=None):
    _say(random.choice(FORTUNES))


ANIMALS = {
    "cow": ["        \\   ^__^", "         \\  (oo)\\_______", "            (__)\\       )\\/\\",
            "                ||----w |", "                ||     ||"],
    "tux": ["   \\", "    \\    .--.", "     \\  |o_o |", "        |:_/ |", "       //   \\ \\",
            "      (|     | )", "     /'\\_   _/`\\", "     \\___)=(___/"],
}


def cowsay_lines(text, animal="cow"):
    text = _clean(text, 160) or "Moo!"
    words, lines, cur = text.split(), [], ""
    for w in words:
        if len(cur) + len(w) + (1 if cur else 0) > 30:
            lines.append(cur)
            cur = w[:30]
        else:
            cur = (cur + " " + w).strip()
    lines.append(cur)
    width = max(len(l) for l in lines)
    out = [" " + "_" * (width + 2)]
    if len(lines) == 1:
        out.append("< %s >" % lines[0].ljust(width))
    else:
        for i, l in enumerate(lines):
            left, right = ("/", "\\") if i == 0 else (("\\", "/") if i == len(lines) - 1 else ("|", "|"))
            out.append("%s %s %s" % (left, l.ljust(width), right))
    out.append(" " + "-" * (width + 2))
    return out + ANIMALS.get(animal, ANIMALS["cow"])


def cmd_cowsay(args=None):
    args = list(args or [])
    animal = "cow"
    if len(args) >= 2 and args[0] == "-f":
        animal = args[1] if args[1] in ANIMALS else "cow"
        args = args[2:]
    for line in cowsay_lines(" ".join(args) if args else random.choice(FORTUNES), animal):
        _say(line)


class MatrixRain:
    WIDTH, HEIGHT = 48, 16
    CHARS = "01ABCDEFGHIJKLMNOPQRSTUVWXYZ$#@%&*+=<>"

    def __init__(self, rng=None):
        self.rng = rng or random.Random()
        self.drops = [self.rng.randrange(-self.HEIGHT, self.HEIGHT) for _ in range(self.WIDTH)]
        self.grid = [[" "] * self.WIDTH for _ in range(self.HEIGHT)]

    def step(self):
        for row in range(self.HEIGHT - 1, 0, -1):
            self.grid[row] = self.grid[row - 1][:]
        self.grid[0] = [" "] * self.WIDTH
        for col in range(self.WIDTH):
            self.drops[col] += 1
            if self.drops[col] > 0 and self.rng.random() < 0.9:
                self.grid[0][col] = self.rng.choice(self.CHARS)
            if self.drops[col] > self.rng.randrange(self.HEIGHT, self.HEIGHT * 3):
                self.drops[col] = -self.rng.randrange(0, self.HEIGHT)

    def text(self):
        rows = []
        for r, row in enumerate(self.grid):
            shade = "\033[32m" if r > 2 else "\033[1;37m" if r == 0 else "\033[1;32m"
            rows.append(shade + "".join(row) + RESET)
        return "\n".join(rows)


def cmd_matrix(args=None):
    rain = MatrixRain()

    def frame():
        rain.step()
        return rain.text()
    _live(frame, 0.12)


# ----------------------------------------------------------------------------------------------- games: engines
class SnakeGame:
    """Snake on a w x h board. head = body[0]. No Tk, no terminal: just the rules."""
    DIRS = {"U": (0, -1), "D": (0, 1), "L": (-1, 0), "R": (1, 0)}

    def __init__(self, w=20, h=12, rng=None):
        self.w, self.h = w, h
        self.rng = rng or random.Random()
        self.reset()

    def reset(self):
        cx, cy = self.w // 2, self.h // 2
        self.body = [(cx, cy), (cx - 1, cy), (cx - 2, cy)]
        self.dir = self.pending = (1, 0)
        self.score, self.alive, self.won, self.food = 0, True, False, None
        self._place_food()

    def _place_food(self):
        free = [(x, y) for x in range(self.w) for y in range(self.h) if (x, y) not in self.body]
        if not free:
            self.food, self.alive, self.won = None, False, True
            return
        self.food = self.rng.choice(free)

    def turn(self, name):
        d = self.DIRS.get(name)
        if d and (d[0] != -self.dir[0] or d[1] != -self.dir[1]):
            self.pending = d

    def step(self):
        if not self.alive:
            return
        self.dir = self.pending
        nx, ny = self.body[0][0] + self.dir[0], self.body[0][1] + self.dir[1]
        ate = (nx, ny) == self.food
        solid = self.body if ate else self.body[:-1]          # the tail moves out of the way unless we eat
        if not (0 <= nx < self.w and 0 <= ny < self.h) or (nx, ny) in solid:
            self.alive = False
            return
        self.body.insert(0, (nx, ny))
        if ate:
            self.score += 1
            self._place_food()
        else:
            self.body.pop()

    def text(self):
        rows = ["+" + "-" * self.w + "+"]
        for y in range(self.h):
            row = ""
            for x in range(self.w):
                if (x, y) == self.body[0]:
                    row += "\033[1;32m@\033[0m"
                elif (x, y) in self.body:
                    row += "\033[32mo\033[0m"
                elif (x, y) == self.food:
                    row += "\033[31m*\033[0m"
                else:
                    row += " "
            rows.append("|" + row + "|")
        rows.append("+" + "-" * self.w + "+")
        return "\n".join(rows) + "\nScore: %d" % self.score


TETRIS_SHAPES = {
    "I": [(0, 1), (1, 1), (2, 1), (3, 1)], "O": [(1, 0), (2, 0), (1, 1), (2, 1)],
    "T": [(1, 0), (0, 1), (1, 1), (2, 1)], "S": [(1, 0), (2, 0), (0, 1), (1, 1)],
    "Z": [(0, 0), (1, 0), (1, 1), (2, 1)], "J": [(0, 0), (0, 1), (1, 1), (2, 1)],
    "L": [(2, 0), (0, 1), (1, 1), (2, 1)],
}
TETRIS_COLORS = {"I": 36, "O": 33, "T": 35, "S": 32, "Z": 31, "J": 34, "L": 37}


class TetrisGame:
    """Tetris on a 10 x 20 board with the usual 7 pieces (7-bag). No Tk, no terminal: just the rules."""

    def __init__(self, w=10, h=20, rng=None):
        self.w, self.h = w, h
        self.rng = rng or random.Random()
        self.board = [[None] * w for _ in range(h)]
        self.bag, self.score, self.lines, self.level, self.over = [], 0, 0, 1, False
        self.kind, self.cells, self.px, self.py = None, [], 0, 0
        self._spawn()

    def _next_kind(self):
        if not self.bag:
            self.bag = list(TETRIS_SHAPES)
            self.rng.shuffle(self.bag)
        return self.bag.pop()

    def _spawn(self):
        self.kind = self._next_kind()
        self.cells = list(TETRIS_SHAPES[self.kind])
        self.px, self.py = self.w // 2 - 2, 0
        if not self._fits(self.cells, self.px, self.py):
            self.over = True

    def _fits(self, cells, px, py):
        for cx, cy in cells:
            x, y = px + cx, py + cy
            if x < 0 or x >= self.w or y >= self.h or (y >= 0 and self.board[y][x] is not None):
                return False
        return True

    def move(self, dx):
        if not self.over and self._fits(self.cells, self.px + dx, self.py):
            self.px += dx
            return True
        return False

    def rotate(self):
        if self.over or self.kind == "O":
            return False
        turned = [(-cy, cx) for cx, cy in self.cells]
        mx, my = min(c[0] for c in turned), min(c[1] for c in turned)
        turned = [(cx - mx, cy - my) for cx, cy in turned]
        for kick in (0, -1, 1, -2, 2):                       # simple wall kicks
            if self._fits(turned, self.px + kick, self.py):
                self.cells, self.px = turned, self.px + kick
                return True
        return False

    def _lock(self):
        for cx, cy in self.cells:
            y = self.py + cy
            if 0 <= y < self.h:
                self.board[y][self.px + cx] = self.kind
        full = [y for y in range(self.h) if all(c is not None for c in self.board[y])]
        for y in full:
            del self.board[y]
            self.board.insert(0, [None] * self.w)
        if full:
            self.lines += len(full)
            self.score += {1: 100, 2: 300, 3: 500, 4: 800}[len(full)] * self.level
            self.level = 1 + self.lines // 10
        self._spawn()

    def drop(self):
        """Move down one row. Returns True if the piece landed (and the next piece appeared)."""
        if self.over:
            return False
        if self._fits(self.cells, self.px, self.py + 1):
            self.py += 1
            return False
        self._lock()
        return True

    def hard_drop(self):
        if self.over:
            return
        while self._fits(self.cells, self.px, self.py + 1):
            self.py += 1
            self.score += 2
        self._lock()

    def interval(self):
        return max(0.08, 0.6 - 0.05 * (self.level - 1))

    def cell_at(self, x, y):
        for cx, cy in self.cells:
            if (self.px + cx, self.py + cy) == (x, y):
                return self.kind
        return self.board[y][x]

    def text(self):
        rows = ["+" + "--" * self.w + "+"]
        for y in range(self.h):
            row = ""
            for x in range(self.w):
                k = self.cell_at(x, y)
                row += ("\033[%dm[]\033[0m" % TETRIS_COLORS[k]) if k else " ."
            rows.append("|" + row + "|")
        rows.append("+" + "--" * self.w + "+")
        return "\n".join(rows) + "\nScore: %d   Lines: %d   Level: %d" % (self.score, self.lines, self.level)


# ----------------------------------------------------------------------------------------------- doom (an original raycaster)
class DoomGame:
    """A small first-person shooter drawn with text: an original ray-casting game written for TerminalOS (no id Software
    code, levels or art). Walk with W / S, turn with A / D, shoot with F or Space. Clear the level of monsters."""
    MAP = ["################",
           "#P.....#.......#",
           "#..##..#..E....#",
           "#..#.....##....#",
           "#..#..E..#.....#",
           "#......###..E..#",
           "#.####.........#",
           "#.E..#....##...#",
           "#....#..E..#...#",
           "#..#.......#..E#",
           "#..#...##......#",
           "################"]
    W, H, FOV = 64, 18, math.pi / 3
    SHADES = "@#%*+=-:. "

    def __init__(self, seed=None):
        self.rng = random.Random(seed)
        self.walls = [[c == "#" for c in row] for row in self.MAP]
        self.enemies = []
        self.px = self.py = 1.5
        self.ang = 0.0
        for y, row in enumerate(self.MAP):
            for x, c in enumerate(row):
                if c == "P":
                    self.px, self.py = x + 0.5, y + 0.5
                elif c == "E":
                    self.enemies.append({"x": x + 0.5, "y": y + 0.5, "hp": 2})
        self.health, self.ammo, self.score, self.kills = 100, 40, 0, 0
        self.alive = True
        self.message = "Find and shoot every monster. F or Space fires."
        self.total = len(self.enemies)

    @property
    def over(self):
        return (not self.alive) or not self.enemies

    def blocked(self, x, y):
        cx, cy = int(x), int(y)
        if cy < 0 or cy >= len(self.walls) or cx < 0 or cx >= len(self.walls[0]) or self.walls[cy][cx]:
            return True
        return any(abs(e["x"] - x) < 0.45 and abs(e["y"] - y) < 0.45 for e in self.enemies)

    def turn(self, d):
        self.ang = (self.ang + d * 0.2) % (2 * math.pi)

    def move(self, dist):
        nx, ny = self.px + math.cos(self.ang) * dist, self.py + math.sin(self.ang) * dist
        if not self.blocked(nx, ny):
            self.px, self.py = nx, ny
        elif not self.blocked(nx, self.py):
            self.px = nx
        elif not self.blocked(self.px, ny):
            self.py = ny

    def cast(self, a):
        """Distance from the player to the first wall in direction a (DDA)."""
        dx, dy = math.cos(a), math.sin(a)
        mx, my = int(self.px), int(self.py)
        ddx = abs(1 / dx) if dx else 1e30
        ddy = abs(1 / dy) if dy else 1e30
        sx, sy = (1, -1)[dx < 0], (1, -1)[dy < 0]
        sdx = ((mx + 1 - self.px) if dx >= 0 else (self.px - mx)) * ddx
        sdy = ((my + 1 - self.py) if dy >= 0 else (self.py - my)) * ddy
        for _ in range(64):
            if sdx < sdy:
                sdx += ddx; mx += sx; dist = sdx - ddx
            else:
                sdy += ddy; my += sy; dist = sdy - ddy
            if my < 0 or my >= len(self.walls) or mx < 0 or mx >= len(self.walls[0]) or self.walls[my][mx]:
                return max(dist, 0.05)
        return 64.0

    def _rel(self, e):
        dx, dy = e["x"] - self.px, e["y"] - self.py
        d = math.hypot(dx, dy)
        diff = (math.atan2(dy, dx) - self.ang + math.pi) % (2 * math.pi) - math.pi
        return d, diff

    def fire(self):
        if not self.alive:
            return
        if self.ammo <= 0:
            self.message = "Click. Out of ammo."
            return
        self.ammo -= 1
        best = None
        for e in self.enemies:
            d, diff = self._rel(e)
            if d > 0.2 and abs(diff) < math.atan2(0.35, d) and self.cast(self.ang + diff) > d:
                if best is None or d < best[0]:
                    best = (d, e)
        if best is None:
            self.message = "You miss."
            return
        e = best[1]
        e["hp"] -= 1
        if e["hp"] <= 0:
            self.enemies.remove(e)
            self.kills += 1
            self.score += 10
            self.message = "Monster down! (%d left)" % len(self.enemies)
            if not self.enemies:
                self.message = "LEVEL CLEAR! Score %d." % self.score
        else:
            self.message = "Hit!"

    def step(self):
        """The monsters' turn: walk towards the player, bite when next to them."""
        if not self.alive:
            return
        for e in self.enemies:
            d, _ = self._rel(e)
            if d < 1.1:
                if self.rng.random() < 0.6:
                    self.health -= 8
                    self.message = "A monster bites you! (-8)"
            elif d < 9 and self.cast(math.atan2(e["y"] - self.py, e["x"] - self.px)) > d * 0.9:
                ux, uy = (self.px - e["x"]) / d, (self.py - e["y"]) / d
                for nx, ny in ((e["x"] + ux * 0.4, e["y"] + uy * 0.4), (e["x"] + ux * 0.4, e["y"]), (e["x"], e["y"] + uy * 0.4)):
                    if not self.walls[int(ny)][int(nx)] and all(o is e or abs(o["x"] - nx) > 0.45 or abs(o["y"] - ny) > 0.45 for o in self.enemies) \
                            and math.hypot(nx - self.px, ny - self.py) > 0.6:
                        e["x"], e["y"] = nx, ny
                        break
        if self.health <= 0:
            self.health, self.alive = 0, False
            self.message = "You died."

    def scene(self, cols):
        """What the desktop app draws: ([wall distance per column], [(column, height fraction, distance)] far -> near)."""
        dists = []
        for x in range(cols):
            a = self.ang + (x / cols - 0.5) * self.FOV
            dists.append(self.cast(a) * math.cos(a - self.ang))
        sprites = []
        for e in sorted(self.enemies, key=lambda e: -self._rel(e)[0]):
            d, diff = self._rel(e)
            if abs(diff) > self.FOV / 2 + 0.2 or d < 0.3:
                continue
            sprites.append(((diff / self.FOV + 0.5) * cols, 0.8 / (d * math.cos(diff)), d))
        return dists, sprites

    def frame(self):
        """The picture as a list of H strings (no colours)."""
        W, H = self.W, self.H
        zbuf = [0.0] * W
        grid = [[" "] * W for _ in range(H)]
        for x in range(W):
            a = self.ang + (x / W - 0.5) * self.FOV
            d = self.cast(a) * math.cos(a - self.ang)
            zbuf[x] = d
            h = min(H, int(H / d))
            top = (H - h) // 2
            ch = self.SHADES[min(len(self.SHADES) - 1, int(d * 1.2))]
            for y in range(H):
                if top <= y < top + h:
                    grid[y][x] = ch
                elif y >= H // 2 + h // 2:
                    grid[y][x] = "." if (y - H // 2) % 3 == 0 else " "
        for e in sorted(self.enemies, key=lambda e: -self._rel(e)[0]):
            d, diff = self._rel(e)
            if abs(diff) > self.FOV / 2 + 0.2 or d < 0.3:
                continue
            col = int((diff / self.FOV + 0.5) * W)
            size = max(1, min(H, int(H / (d * math.cos(diff)) * 0.8)))
            half_w = max(1, size // 2)
            top = (H - size) // 2
            for x in range(col - half_w, col + half_w + 1):
                if 0 <= x < W and zbuf[x] > d:
                    for y in range(top, min(H, top + size)):
                        grid[y][x] = "M" if abs(x - col) < half_w or half_w == 1 else "m"
        return ["".join(r) for r in grid]

    def text(self):
        rows = []
        for r in self.frame():
            rows.append(r.replace("M", "\033[31;1mM\033[0m").replace("m", "\033[31mm\033[0m"))
        cross = len(rows) // 2
        bar = "HP %3d   Ammo %2d   Kills %d/%d   Score %d" % (self.health, self.ammo, self.kills, self.total, self.score)
        return "+" + "-" * self.W + "+\n" + "\n".join("|" + r + "|" for r in rows) + "\n+" + "-" * self.W + "+\n" + bar + "\n" + self.message


def cmd_doom(args=None):
    game = DoomGame()
    keys = {"W": lambda g: g.move(0.35), "S": lambda g: g.move(-0.35), "A": lambda g: g.turn(-1), "D": lambda g: g.turn(1),
            "F": lambda g: g.fire(), " ": lambda g: g.fire()}
    _play(game, lambda g: g.text(), keys, lambda: 0.55, "DOOM-STYLE SHOOTER (an original ray-caster)",
          "W/S walk, A/D turn, F or Space fire, Q quit")


def _realtime_keys_ok():
    try:
        return (not HAS_MSVCRT) and sys.stdin.isatty() and sys.stdout.isatty()
    except Exception:
        return False


def _play(game, render, keymap, gravity, title, help_line):
    """Run a game. Real keys when this is a real terminal; otherwise one line of keys per turn."""
    if _realtime_keys_ok():
        sys.stdout.write("\033[?25l")
        try:
            nxt = time.time() + gravity()
            while not game_over(game):
                key = NonBlockingInput.get_key()
                if key == "Q":
                    break
                if key and key in keymap:
                    keymap[key](game)
                if time.time() >= nxt:
                    game_step(game)
                    nxt = time.time() + gravity()
                sys.stdout.write("\033[H\033[J" + title + "\n" + render(game) + "\n" + help_line + "\n")
                sys.stdout.flush()
        finally:
            sys.stdout.write("\033[?25h")
            sys.stdout.flush()
    else:
        _say(title + "  (turn mode: type keys then Enter, e.g. 'aas' or just Enter; q quits)")
        while not game_over(game):
            _say(render(game))
            _say(help_line)
            try:
                line = input("keys> ").strip().upper()
            except (EOFError, KeyboardInterrupt):
                break
            if line == "Q":
                break
            for ch in line[:12]:
                if ch in keymap:
                    keymap[ch](game)
            game_step(game)
    _say(render(game))
    _say("Game over. Score: %d" % game.score)


def game_over(game):
    return (not game.alive) if isinstance(game, SnakeGame) else game.over


def game_step(game):
    if isinstance(game, SnakeGame) or isinstance(game, DoomGame):
        game.step()
    else:
        game.drop()


def cmd_snake(args=None):
    game = SnakeGame()
    keys = {"W": lambda g: g.turn("U"), "S": lambda g: g.turn("D"), "A": lambda g: g.turn("L"), "D": lambda g: g.turn("R")}
    _play(game, lambda g: g.text(), keys, lambda: max(0.07, 0.18 - 0.004 * game.score), "SNAKE",
          "W A S D to steer, Q to quit")


def cmd_tetris(args=None):
    game = TetrisGame()
    keys = {"A": lambda g: g.move(-1), "D": lambda g: g.move(1), "W": lambda g: g.rotate(), "S": lambda g: g.drop(),
            " ": lambda g: g.hard_drop(), "X": lambda g: g.hard_drop()}
    _play(game, lambda g: g.text(), keys, game.interval, "TETRIS",
          "A D move, W rotate, S down, Space/X drop, Q quit")


# ----------------------------------------------------------------------------------------------- backup / restore
BACKUP_SKIP_DIRS = {"venv", "__pycache__", ".browser_profile", ".browser_profile_firefox", ".wallpaper_cache",
                    ".photos_cache", ".plugin_data"}
BACKUP_MAX_BYTES = 500 * 1024 * 1024
BACKUP_MAX_FILES = 20000


def backup_make(home, out_path):
    """Zip `home` (without caches, venv and browser profiles) into out_path. Returns (files, bytes)."""
    files = size = 0
    out_abs = os.path.abspath(out_path)
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as z:
        for base, dirs, names in os.walk(home):
            dirs[:] = [d for d in dirs if d not in BACKUP_SKIP_DIRS and not d.startswith(".browser_profile")
                       and not os.path.islink(os.path.join(base, d))]
            for name in names:
                full = os.path.join(base, name)
                if os.path.abspath(full) == out_abs or os.path.islink(full) or not os.path.isfile(full):
                    continue
                if name.startswith("backup-") and name.endswith(".zip"):
                    continue
                size += os.path.getsize(full)
                files += 1
                if size > BACKUP_MAX_BYTES or files > BACKUP_MAX_FILES:
                    raise ValueError("too big for a backup (limit %d MB / %d files)" % (BACKUP_MAX_BYTES >> 20, BACKUP_MAX_FILES))
                z.write(full, os.path.relpath(full, home))
    return files, size


def backup_check_members(z):
    """Names that are safe to extract (relative, no .., no symlinks); raises ValueError for a hostile / huge archive."""
    total, safe = 0, []
    infos = z.infolist()
    if len(infos) > BACKUP_MAX_FILES:
        raise ValueError("the archive has too many files")
    for info in infos:
        name = info.filename.replace("\\", "/")
        parts = [p for p in name.split("/") if p]
        if (not parts or name.startswith("/") or ".." in parts or re.match(r"^[A-Za-z]:", name)
                or (info.external_attr >> 16) & 0o170000 == 0o120000):
            raise ValueError("unsafe entry in the archive: %s" % _clean(info.filename, 60))
        total += info.file_size
        if total > BACKUP_MAX_BYTES:
            raise ValueError("the archive is too big to unpack here")
        safe.append((info, os.sep.join(parts)))
    return safe


def backup_restore(zip_path, target):
    os.makedirs(target, exist_ok=True)
    count = 0
    with zipfile.ZipFile(zip_path) as z:
        for info, rel in backup_check_members(z):
            dest = os.path.realpath(os.path.join(target, rel))
            if not dest.startswith(os.path.realpath(target) + os.sep):
                raise ValueError("unsafe entry in the archive: %s" % _clean(rel, 60))
            if info.is_dir():
                os.makedirs(dest, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with z.open(info) as src, open(dest, "wb") as dst:
                shutil.copyfileobj(src, dst)
            count += 1
    return count


def cmd_backup(args=None):
    try:
        home = user_home()
        desk = os.path.join(home, "Desktop")
        os.makedirs(desk, exist_ok=True)
        out = os.path.join(desk, "backup-%s.zip" % time.strftime("%Y%m%d-%H%M%S"))
        files, size = backup_make(home, out)
        _say("Backup written: Desktop/%s  (%d files, %.1f MB)" % (os.path.basename(out), files, size / 1048576.0))
    except (ValueError, OSError) as e:
        _say("backup: %s" % e)


def cmd_restore(args=None):
    args = list(args or [])
    here = "--here" in args
    args = [a for a in args if a != "--here"]
    if len(args) != 1:
        _say("usage: restore <backup.zip> [--here]\n  (default: unpack into restored/<time>; --here merges into your home folder and asks first)")
        return
    path = resolve_path(args[0])
    if path is None:
        return
    try:
        home = user_home()
        if not os.path.isfile(path) or not zipfile.is_zipfile(path):
            _say("restore: not a zip file")
            return
        if here:
            if input("Unpack into your home folder, replacing files with the same name? (y/n): ").strip().lower() != "y":
                _say("restore: cancelled")
                return
            target = home
        else:
            target = os.path.join(home, "restored", time.strftime("%Y%m%d-%H%M%S"))
        n = backup_restore(path, target)
        _say("Restored %d files into %s" % (n, os.path.relpath(target, home) if target != home else "your home folder"))
    except (ValueError, OSError, zipfile.BadZipFile, EOFError) as e:
        _say("restore: %s" % e)


# ----------------------------------------------------------------------------------------------- schedule
SCHEDULE_ALLOWED = {"whoami", "pwd", "ls", "cat", "write", "touch", "mkdir", "sysinfo", "backup", "fortune",
                    "cal", "calc", "msg", "cowsay", "clock"}
SCHEDULE_MAX_JOBS = 20
_schedule_jobs = {}
_schedule_next = [1]
_schedule_lock = threading.Lock()


def schedule_parse_when(text, now=None):
    """'90' (seconds from now), '5m', '2h' or 'HH:MM' (next time that is on the clock) -> seconds. ValueError."""
    now = now or datetime.datetime.now()
    text = text.strip().lower()
    m = re.match(r"^(\d+)([smh]?)$", text)
    if m:
        value = int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600}[m.group(2)]
    else:
        m = re.match(r"^(\d{1,2}):(\d{2})$", text)
        if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
            raise ValueError("when? use seconds (90), 5m, 2h or a time like 18:30")
        target = now.replace(hour=int(m.group(1)), minute=int(m.group(2)), second=0, microsecond=0)
        if target <= now:
            target += datetime.timedelta(days=1)
        value = int((target - now).total_seconds())
    if not 1 <= value <= 7 * 86400:
        raise ValueError("between 1 second and 7 days")
    return value


def _schedule_log(line):
    try:
        with open(os.path.join(plugin_dir(), "schedule.log"), "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + line + "\n")
    except Exception:
        pass


def schedule_add(owner, seconds, command, repeat=False):
    words = command.split()
    if not words or words[0].lower() not in SCHEDULE_ALLOWED:
        raise ValueError("only these commands can be scheduled: " + " ".join(sorted(SCHEDULE_ALLOWED)))
    with _schedule_lock:
        if len(_schedule_jobs) >= SCHEDULE_MAX_JOBS:
            raise ValueError("too many scheduled jobs (limit %d)" % SCHEDULE_MAX_JOBS)
        job_id = _schedule_next[0]
        _schedule_next[0] += 1
        job = {"id": job_id, "owner": owner, "command": command[:200], "every": seconds if repeat else 0,
               "due": time.time() + seconds, "cancel": threading.Event()}
        _schedule_jobs[job_id] = job

    def runner():
        while not job["cancel"].wait(min(1.0, max(0.05, job["due"] - time.time()))):
            if time.time() < job["due"]:
                continue
            if _whoami() != owner:                      # the person logged out / switched: the job ends
                break
            try:
                result = terminal_run(job["command"])
                _schedule_log("job %d ran '%s': %s" % (job_id, job["command"], _clean(result or "(no output)", 200)))
            except Exception as e:
                _schedule_log("job %d failed: %s" % (job_id, e))
            if not job["every"]:
                break
            job["due"] = time.time() + job["every"]
        with _schedule_lock:
            _schedule_jobs.pop(job_id, None)

    threading.Thread(target=runner, daemon=True).start()
    return job_id


def cmd_schedule(args=None):
    args = list(args or [])
    me = _whoami()
    action = args[0].lower() if args else "list"
    try:
        if action == "list":
            mine = [j for j in _schedule_jobs.values() if j["owner"] == me]
            if not mine:
                _say("No scheduled jobs. Example: schedule add 5m backup     schedule add --every 1h sysinfo")
            for j in sorted(mine, key=lambda j: j["id"]):
                _say("%3d  in %5ds  %s%s" % (j["id"], max(0, int(j["due"] - time.time())), j["command"],
                                            "   (every %ds)" % j["every"] if j["every"] else ""))
        elif action == "add" and len(args) >= 3:
            rest = args[1:]
            repeat = rest[0] == "--every"
            if repeat:
                rest = rest[1:]
            if len(rest) < 2:
                raise ValueError("usage: schedule add [--every] <when> <command...>")
            seconds = schedule_parse_when(rest[0])
            if repeat and seconds < 5:
                raise ValueError("a repeating job needs at least 5 seconds")
            job_id = schedule_add(me, seconds, " ".join(rest[1:]), repeat)
            _say("Job %d scheduled. Results go to your schedule log: schedule log" % job_id)
        elif action in ("cancel", "remove") and len(args) == 2 and args[1].isdigit():
            job = _schedule_jobs.get(int(args[1]))
            if job is None or job["owner"] != me:
                raise ValueError("no such job of yours")
            job["cancel"].set()
            _say("Job %s cancelled." % args[1])
        elif action == "log":
            try:
                with open(os.path.join(plugin_dir(), "schedule.log"), "r", encoding="utf-8") as f:
                    _say("".join(f.readlines()[-20:]).rstrip() or "(empty)")
            except OSError:
                _say("(no log yet)")
        else:
            _say("usage: schedule list | add [--every] <when> <command...> | cancel <id> | log\n  when: 90 (seconds), 5m, 2h or 18:30")
    except ValueError as e:
        _say("schedule: %s" % e)


# ----------------------------------------------------------------------------------------------- Hacking Lab (engine)
class HackLab:
    """Five self-contained puzzles that teach how weak passwords are broken. Every secret is made up on the spot:
    nothing here touches your real accounts or the real root password."""
    WORDS = ["sunshine", "dragon", "letmein", "monkey", "football", "qwerty", "welcome", "shadow", "princess",
             "iloveyou", "starwars", "baseball", "superman", "freedom", "trustno1", "whatever", "hunter2", "pepper",
             "mustang", "cookie"]
    KEY_POOL = ["alpha", "bravo", "cobalt", "delta", "ember", "falcon", "garnet"]
    TITLES = ["1  Weak password", "2  Not encryption", "3  Crack the PIN", "4  Old cipher", "5  No attempt limit"]

    def __init__(self, rng=None):
        self.rng = rng or random.SystemRandom()
        self.password = self.rng.choice(self.WORDS)
        self.pin = "%04d" % self.rng.randrange(10000)
        self.pin_hash = hashlib.sha256(self.pin.encode()).hexdigest()
        self.shift = self.rng.randrange(1, 26)
        self.plain = self.rng.choice(["rootaccess", "openthedoor", "terminalos", "hackthelab", "secretword"])
        self.cipher = self.caesar(self.plain, self.shift)
        self.key = self.rng.choice(self.KEY_POOL)
        self.attempts = [0] * 5
        self.solved = set()

    @staticmethod
    def caesar(text, shift):
        return "".join(chr((ord(c) - 97 + shift) % 26 + 97) if "a" <= c <= "z" else c for c in text)

    def info(self, n):
        """(story, material, hint) for level 0..4."""
        if n == 0:
            return ("A login screen accepts any number of tries. A leaked list of the 20 most common passwords is on "
                    "the table. Which one opens the account 'admin'? Try them one by one.\n(Real systems slow you "
                    "down or lock you out after a few wrong tries.)", "\n".join(self.WORDS),
                    "Dictionary attack: people choose words from a short list. Test each word of the list.")
        if n == 1:
            enc = base64.b64encode(("password=" + self.password).encode()).decode()
            return ("A config file stores the password as: %s\nIs that safe? Find the password." % enc, enc,
                    "Base64 is only a way to write bytes as text. Anyone can undo it: base64.b64decode(...).")
        if n == 2:
            return ("A system keeps only the SHA-256 hash of a 4-digit PIN:\n%s\nThere are just 10,000 PINs. Find "
                    "it. (Press 'Show me the attack' to watch a computer do it.)" % self.pin_hash, self.pin_hash,
                    "Hash every PIN from 0000 to 9999 and compare. A salt or a longer secret makes this impractical.")
        if n == 3:
            return ("An old message was 'encrypted' with a Caesar cipher (every letter moved by a fixed amount):\n%s\n"
                    "What does it say?" % self.cipher, self.cipher,
                    "Only 25 shifts exist. Try them all, look for a word that makes sense.")
        return ("A door opens with one of these 7 key words: %s\nThe door never locks you out. Which one is it? "
                "(Answer by trying: the lab says 'denied' or 'open'.)" % ", ".join(self.KEY_POOL), ", ".join(self.KEY_POOL),
                "With 7 options and unlimited tries you win in at most 7 attempts. That is why real systems add "
                "attempt limits and long random keys.")

    def check(self, n, answer):
        answer = str(answer).strip().lower()
        self.attempts[n] += 1
        ok = answer == [self.password, self.password, self.pin, self.plain, self.key][n]
        if ok:
            self.solved.add(n)
        return ok

    def demo_bruteforce(self):
        """Really try every PIN: returns (pin, tries, seconds)."""
        t0 = time.time()
        for i in range(10000):
            pin = "%04d" % i
            if hashlib.sha256(pin.encode()).hexdigest() == self.pin_hash:
                return pin, i + 1, time.time() - t0
        return None, 10000, time.time() - t0


# ----------------------------------------------------------------------------------------------- Tk helpers
class _Skin:
    """Keeps widgets coloured for the current dark / light appearance."""
    def __init__(self, win):
        self.win = win
        self.items = []
        win.on_theme_change(self.restyle)

    def add(self, widget, role="panel"):
        self.items.append((widget, role))
        self._paint(widget, role)
        return widget

    def _paint(self, w, role):
        t = self.win.theme
        spec = {"panel": dict(bg=t["panel"], fg=t["panel_fg"]), "dim": dict(bg=t["panel"], fg=t["sub_fg"]),
                "btn": dict(bg=t["btn"], fg=t["btn_fg"]), "primary": dict(bg=t["accent"], fg=t["accent_fg"]),
                "field": dict(bg=t["field"], fg=t["panel_fg"]), "frame": dict(bg=t["panel"])}[role]
        try:
            if role == "field" and isinstance(w, (tk.Entry, tk.Text, tk.Listbox)):
                spec = dict(spec, insertbackground=t["panel_fg"]) if not isinstance(w, tk.Listbox) else spec
            w.configure(**spec)
        except tk.TclError:
            pass

    def restyle(self):
        for w, role in list(self.items):
            self._paint(w, role)

    def label(self, parent, text="", role="panel", **kw):
        return self.add(tk.Label(parent, text=text, **kw), role)

    def button(self, parent, text, command, primary=False, **kw):
        b = tk.Label(parent, text=text, padx=12, pady=6, cursor="hand2", **kw)
        b.bind("<Button-1>", lambda e: command())
        return self.add(b, "primary" if primary else "btn")

    def frame(self, parent, **kw):
        return self.add(tk.Frame(parent, **kw), "frame")


# ----------------------------------------------------------------------------------------------- Calculator
def build_calculator(win):
    skin = _Skin(win)
    state = {"expr": "", "ans": 0}
    shown = tk.StringVar(value="0")
    top = skin.label(win.frame, "", "field", textvariable=shown, anchor="e", font=("Helvetica", 28), padx=14, pady=10)
    top.pack(fill="x", padx=10, pady=(10, 6))
    note = skin.label(win.frame, "", "dim", font=("Helvetica", 11), anchor="e")
    note.pack(fill="x", padx=14)

    def refresh():
        shown.set(state["expr"] or "0")

    def press(key):
        note.configure(text="")
        if key == "C":
            state["expr"] = ""
        elif key == "⌫":
            state["expr"] = state["expr"][:-1]
        elif key == "=":
            if not state["expr"]:
                return
            try:
                value = calc_eval(state["expr"], {"ans": state["ans"]})
                state["ans"] = value
                state["expr"] = calc_format(value)
            except ValueError as e:
                note.configure(text=str(e))
        else:
            if len(state["expr"]) < 60:
                state["expr"] += key
        refresh()

    grid = skin.frame(win.frame)
    grid.pack(padx=10, pady=8)
    rows = [["C", "(", ")", "⌫"], ["7", "8", "9", "÷"], ["4", "5", "6", "×"],
            ["1", "2", "3", "-"], ["0", ".", "=", "+"]]
    for r, row in enumerate(rows):
        for c, key in enumerate(row):
            b = skin.button(grid, key, lambda k=key: press(k), primary=key == "=", width=4, font=("Helvetica", 18))
            b.grid(row=r, column=c, padx=3, pady=3)

    def on_key(event):
        ch = event.char
        if event.keysym == "Return":
            press("=")
        elif event.keysym == "BackSpace":
            press("⌫")
        elif event.keysym == "Escape":
            press("C")
        elif ch and ch in "0123456789.+-*/()^%":
            press({"*": "×", "/": "÷"}.get(ch, ch))
    win.frame.bind("<Key>", on_key)
    win.frame.bind("<Button-1>", lambda e: win.frame.focus_set())
    win.frame.focus_set()
    win.set_title("Calculator")


# ----------------------------------------------------------------------------------------------- Clock / Calendar
def build_clock(win):
    skin = _Skin(win)
    mono = win.mono_font
    big = skin.label(win.frame, "", "panel", font=("Menlo", 40, "bold"))
    big.pack(pady=(14, 0))
    date = skin.label(win.frame, "", "dim", font=("Helvetica", 13))
    date.pack()
    month = {"y": datetime.date.today().year, "m": datetime.date.today().month}
    navrow = skin.frame(win.frame)
    navrow.pack(pady=(10, 0))
    cal = skin.label(win.frame, "", "field", font=mono, justify="left", padx=12, pady=6)

    def draw_cal():
        text = calendar.TextCalendar(calendar.MONDAY).formatmonth(month["y"], month["m"]).rstrip("\n")
        cal.configure(text=text)

    def shift(d):
        m = month["m"] + d
        month["y"] += (m - 1) // 12
        month["m"] = (m - 1) % 12 + 1
        month["y"] = min(9999, max(1, month["y"]))
        draw_cal()
    skin.button(navrow, "◀", lambda: shift(-1)).pack(side="left", padx=4)
    skin.button(navrow, "Today", lambda: (month.update(y=datetime.date.today().year, m=datetime.date.today().month), draw_cal())).pack(side="left", padx=4)
    skin.button(navrow, "▶", lambda: shift(1)).pack(side="left", padx=4)
    cal.pack(pady=8)
    draw_cal()

    sw = {"running": False, "start": 0.0, "acc": 0.0}
    swl = skin.label(win.frame, "0:00.0", "panel", font=("Menlo", 20))
    swl.pack()
    row = skin.frame(win.frame)
    row.pack(pady=4)

    def sw_toggle():
        if sw["running"]:
            sw["acc"] += time.time() - sw["start"]
            sw["running"] = False
        else:
            sw["start"], sw["running"] = time.time(), True

    def sw_reset():
        sw.update(running=False, acc=0.0)
    skin.button(row, "Start / Stop", sw_toggle, primary=True).pack(side="left", padx=4)
    skin.button(row, "Reset", sw_reset).pack(side="left", padx=4)

    tm = {"end": None}
    trow = skin.frame(win.frame)
    trow.pack(pady=6)
    skin.label(trow, "Timer (minutes):", "dim").pack(side="left")
    minutes = skin.add(tk.Entry(trow, width=5, justify="center"), "field")
    minutes.insert(0, "5")
    minutes.pack(side="left", padx=6)
    tml = skin.label(trow, "", "panel", font=("Menlo", 16), width=8)

    def tm_start():
        try:
            m = float(minutes.get())
            if not 0 < m <= 600:
                raise ValueError
        except ValueError:
            win.alert("Timer", "Type a number of minutes between 0 and 600.")
            return
        tm["end"] = time.time() + m * 60
    skin.button(trow, "Start", tm_start).pack(side="left")
    tml.pack(side="left", padx=8)

    def tick():
        now = datetime.datetime.now()
        big.configure(text=now.strftime("%H:%M:%S"))
        date.configure(text=now.strftime("%A, %d %B %Y"))
        total = sw["acc"] + (time.time() - sw["start"] if sw["running"] else 0)
        swl.configure(text="%d:%04.1f" % (total // 60, total % 60))
        if tm["end"] is not None:
            left = tm["end"] - time.time()
            if left <= 0:
                tm["end"] = None
                tml.configure(text="Time's up!")
                win.after(0, lambda: win.alert("Timer", "Time's up!"))
            else:
                tml.configure(text="%d:%02d" % (left // 60, left % 60))
        win.after(200, tick)
    tick()
    win.set_title("Clock")


# ----------------------------------------------------------------------------------------------- Notes
NOTES_MAX = 200
NOTE_BYTES = 200000


def notes_dir():
    path = os.path.join(user_home(), "Notes")
    os.makedirs(path, exist_ok=True)
    return path


def note_filename(name):
    base = re.sub(r"[^A-Za-z0-9 _.-]+", "_", str(name)).strip(" .")[:40]
    return (base or "note") + ".txt"


def build_notes(win):
    skin = _Skin(win)
    cur = {"file": None}
    left = skin.frame(win.frame)
    left.pack(side="left", fill="y", padx=(10, 4), pady=10)
    right = skin.frame(win.frame)
    right.pack(side="left", fill="both", expand=True, padx=(4, 10), pady=10)
    lst = skin.add(tk.Listbox(left, width=20, height=16, exportselection=False, relief="flat", highlightthickness=0), "field")
    lst.pack(fill="y", expand=True)
    text = skin.add(tk.Text(right, wrap="word", relief="flat", font=("Helvetica", 13), undo=True, highlightthickness=0), "field")
    status = skin.label(right, "", "dim", anchor="w", font=("Helvetica", 11))

    def names():
        try:
            return sorted((n for n in os.listdir(notes_dir()) if n.endswith(".txt") and not n.startswith(".")), key=str.lower)[:NOTES_MAX]
        except OSError:
            return []

    def fill():
        lst.delete(0, "end")
        for n in names():
            lst.insert("end", n[:-4])

    def save():
        if cur["file"] is None:
            return
        data = text.get("1.0", "end-1c")[:NOTE_BYTES]
        try:
            with open(os.path.join(notes_dir(), cur["file"]), "w", encoding="utf-8") as f:
                f.write(data)
            status.configure(text="Saved " + cur["file"][:-4])
        except OSError as e:
            status.configure(text="Could not save: %s" % e.strerror)

    def open_note(name):
        save()
        cur["file"] = name
        text.delete("1.0", "end")
        try:
            with open(os.path.join(notes_dir(), name), "r", encoding="utf-8") as f:
                text.insert("1.0", f.read(NOTE_BYTES))
        except (OSError, UnicodeDecodeError):
            text.insert("1.0", "")
        status.configure(text=name[:-4])
        win.set_title("Notes - " + name[:-4])

    def on_select(_e=None):
        sel = lst.curselection()
        if sel:
            open_note(lst.get(sel[0]) + ".txt")

    def new():
        if len(names()) >= NOTES_MAX:
            win.alert("Notes", "That is the most notes you can keep (%d)." % NOTES_MAX)
            return
        name = win.ask("New note", "Name of the note:", "Untitled")
        if not name:
            return
        fn = note_filename(name)
        path = os.path.join(notes_dir(), fn)
        if not os.path.exists(path):
            open(path, "w", encoding="utf-8").close()
        fill()
        open_note(fn)
        if fn[:-4] in lst.get(0, "end"):
            lst.selection_clear(0, "end")
            lst.selection_set(lst.get(0, "end").index(fn[:-4]))

    def delete():
        if cur["file"] and win.confirm("Delete note", "Delete '%s'? This cannot be undone." % cur["file"][:-4], "Delete"):
            try:
                os.remove(os.path.join(notes_dir(), cur["file"]))
            except OSError:
                pass
            cur["file"] = None
            text.delete("1.0", "end")
            fill()

    def to_desktop():
        if not cur["file"]:
            return
        save()
        try:
            desk = os.path.join(user_home(), "Desktop")
            os.makedirs(desk, exist_ok=True)
            shutil.copyfile(os.path.join(notes_dir(), cur["file"]), os.path.join(desk, cur["file"]))
            status.configure(text="Copied to the Desktop")
        except OSError as e:
            status.configure(text="Could not copy: %s" % e.strerror)

    bar = skin.frame(right)
    bar.pack(side="top", fill="x")
    for label, fn in (("New", new), ("Save", save), ("To Desktop", to_desktop), ("Delete", delete)):
        skin.button(bar, label, fn).pack(side="left", padx=(0, 6), pady=(0, 6))
    status.pack(side="bottom", fill="x")
    text.pack(fill="both", expand=True)
    lst.bind("<<ListboxSelect>>", on_select)
    text.bind("<FocusOut>", lambda e: save())
    win.on_close(save)
    fill()
    win.set_menus([("Notes", [("New Note", new), ("Save", save), None, ("Close", win.close)])])
    win.set_title("Notes")


# ----------------------------------------------------------------------------------------------- Activity Monitor
def build_monitor(win):
    skin = _Skin(win)
    view = skin.add(tk.Text(win.frame, wrap="none", relief="flat", font=win.mono_font, highlightthickness=0, height=18), "field")
    view.pack(fill="both", expand=True, padx=10, pady=10)
    n = {"i": 0, "cmds": ""}

    def tick():
        if n["i"] % 5 == 0:
            try:
                n["cmds"] = win.run("commands list")
            except Exception:
                n["cmds"] = "(unavailable)"
        n["i"] += 1
        view.configure(state="normal")
        view.delete("1.0", "end")
        view.insert("1.0", suite_top_text() + "\n\nPLUGIN COMMANDS (Settings > Commands switches them)\n" + n["cmds"])
        view.configure(state="disabled")
        win.after(1000, tick)
    tick()
    win.set_title("Activity Monitor")


# ----------------------------------------------------------------------------------------------- Snake (app)
def build_snake(win):
    skin = _Skin(win)
    game = SnakeGame(22, 16)
    cell = 20
    st = {"paused": False, "best": 0}
    head = skin.label(win.frame, "", "panel", font=("Helvetica", 14, "bold"))
    head.pack(pady=(8, 2))
    cv = tk.Canvas(win.frame, width=game.w * cell, height=game.h * cell, highlightthickness=0, bg="#101418")
    cv.pack(padx=10, pady=4)
    skin.label(win.frame, "Arrow keys or WASD   Space: pause   R: restart", "dim", font=("Helvetica", 11)).pack(pady=(0, 8))

    def draw():
        cv.delete("all")
        if game.food:
            fx, fy = game.food
            cv.create_oval(fx * cell + 3, fy * cell + 3, fx * cell + cell - 3, fy * cell + cell - 3, fill="#ff5c5c", outline="")
        for i, (x, y) in enumerate(game.body):
            cv.create_rectangle(x * cell + 1, y * cell + 1, x * cell + cell - 1, y * cell + cell - 1,
                                fill="#7CFC00" if i == 0 else "#2ecc71", outline="")
        st["best"] = max(st["best"], game.score)
        msg = "Score %d   Best %d" % (game.score, st["best"])
        if not game.alive:
            msg += "   YOU WIN!" if game.won else "   GAME OVER (R)"
        elif st["paused"]:
            msg += "   (paused)"
        head.configure(text=msg)

    def tick():
        if game.alive and not st["paused"]:
            game.step()
        draw()
        win.after(max(60, 160 - 3 * game.score), tick)

    def key(e):
        k = e.keysym.lower()
        move = {"up": "U", "w": "U", "down": "D", "s": "D", "left": "L", "a": "L", "right": "R", "d": "R"}
        if k in move:
            game.turn(move[k])
        elif k == "space":
            st["paused"] = not st["paused"]
        elif k == "r":
            game.reset()
            st["paused"] = False
    win.frame.bind("<Key>", key)
    cv.bind("<Key>", key)
    win.frame.bind("<Button-1>", lambda e: win.frame.focus_set())
    cv.bind("<Button-1>", lambda e: cv.focus_set())
    cv.focus_set()
    tick()
    win.set_title("Snake")


def build_doom(win):
    """The same game as the `doom` command in a window (also in the browser desktop). Arrow keys or WASD, F / Space fires."""
    skin = _Skin(win)
    game = DoomGame()
    W, H, COLS = 480, 300, 60
    cw = W // COLS
    head = skin.label(win.frame, "", "panel", font=("Helvetica", 13, "bold"))
    head.pack(pady=(8, 2))
    cv = tk.Canvas(win.frame, width=W, height=H, highlightthickness=0, bg="#000000")
    cv.pack(padx=10, pady=4)
    foot = skin.label(win.frame, "", "dim", font=("Helvetica", 11))
    foot.pack(pady=(0, 2))
    skin.label(win.frame, "Arrow keys or WASD move and turn   F or Space: fire   R: restart", "dim", font=("Helvetica", 11)).pack(pady=(0, 8))
    st = {"n": 0}

    def shade(d, base):
        k = max(0.18, 1.0 - d / 9.0)
        return "#%02x%02x%02x" % tuple(int(c * k) for c in base)

    def draw():
        cv.delete("all")
        cv.create_rectangle(0, 0, W, H // 2, fill="#1d1d2b", outline="")
        cv.create_rectangle(0, H // 2, W, H, fill="#2b2118", outline="")
        dists, sprites = game.scene(COLS)
        for x, d in enumerate(dists):
            h = min(H, int(H / d))
            cv.create_rectangle(x * cw, (H - h) // 2, x * cw + cw, (H + h) // 2, fill=shade(d, (200, 170, 140)), outline="")
        for col, frac, d in sprites:
            h = max(2, int(H * frac))
            w = max(2, int(h * 0.45))
            cx = int(col * cw)
            top = (H - h) // 2
            visible = [x for x in range(max(0, int((cx - w // 2) / cw)), min(COLS, int((cx + w // 2) / cw) + 1)) if dists[x] > d]
            if not visible:
                continue
            x0, x1 = min(visible) * cw, max(visible) * cw + cw
            cv.create_rectangle(x0, top, x1, top + h, fill=shade(d, (200, 40, 40)), outline="")
            cv.create_rectangle(x0, top, x1, top + max(2, h // 5), fill=shade(d, (255, 190, 80)), outline="")
        cv.create_line(W // 2 - 8, H // 2, W // 2 + 8, H // 2, fill="#ffffff")
        cv.create_line(W // 2, H // 2 - 8, W // 2, H // 2 + 8, fill="#ffffff")
        head.configure(text="HP %d   Ammo %d   Kills %d/%d   Score %d" % (game.health, game.ammo, game.kills, game.total, game.score))
        foot.configure(text=game.message)
        if game.over:
            cv.create_text(W // 2, H // 2 - 14, text="LEVEL CLEAR!" if game.alive else "YOU DIED", fill="#ffffff", font=("Helvetica", 28, "bold"))
            cv.create_text(W // 2, H // 2 + 20, text="Press R to play again", fill="#dddddd", font=("Helvetica", 14))

    def tick():
        st["n"] += 1
        if st["n"] % 4 == 0 and not game.over:
            game.step()
        draw()
        win.after(140, tick)

    def key(e):
        k = e.keysym.lower()
        if game.over and k != "r":
            return
        if k in ("up", "w"):
            game.move(0.3)
        elif k in ("down", "s"):
            game.move(-0.3)
        elif k in ("left", "a"):
            game.turn(-1)
        elif k in ("right", "d"):
            game.turn(1)
        elif k in ("f", "space", "control_l"):
            game.fire()
        elif k == "r":
            game.__init__()
        draw()
    win.frame.bind("<Key>", key)
    cv.bind("<Key>", key)
    win.frame.bind("<Button-1>", lambda e: win.frame.focus_set())
    cv.bind("<Button-1>", lambda e: (cv.focus_set(), game.fire(), draw()))
    cv.focus_set()
    tick()
    win.set_title("Doom")


# ----------------------------------------------------------------------------------------------- Hacking Lab (app)
def build_lab(win):
    skin = _Skin(win)
    lab = HackLab()
    path = os.path.join(plugin_dir(), "lab.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            done = {int(i) for i in json.load(f).get("done", []) if str(i).isdigit() and 0 <= int(i) < 5}
    except (OSError, ValueError, AttributeError):
        done = set()
    lab.solved |= done
    cur = {"n": 0}
    side = skin.frame(win.frame)
    side.pack(side="left", fill="y", padx=(10, 4), pady=10)
    main = skin.frame(win.frame)
    main.pack(side="left", fill="both", expand=True, padx=(4, 10), pady=10)
    levels = []
    for i, title in enumerate(HackLab.TITLES):
        lb = skin.label(side, "", "btn", anchor="w", padx=10, pady=8, cursor="hand2", width=20)
        lb.bind("<Button-1>", lambda e, i=i: show(i))
        lb.pack(fill="x", pady=2)
        levels.append(lb)
    skin.label(side, "Practice only. Every\nsecret is made up here;\nno real account is touched.", "dim",
               justify="left", font=("Helvetica", 10)).pack(pady=(12, 0), anchor="w")
    story = skin.label(main, "", "panel", justify="left", anchor="nw", wraplength=380, font=("Helvetica", 13))
    story.pack(fill="x")
    box = skin.add(tk.Text(main, height=9, width=44, wrap="word", relief="flat", font=win.mono_font, highlightthickness=0), "field")
    box.pack(fill="x", pady=8)
    row = skin.frame(main)
    row.pack(fill="x")
    entry = skin.add(tk.Entry(row, width=24, relief="flat"), "field")
    entry.pack(side="left", padx=(0, 6), ipady=4)
    result = skin.label(main, "", "dim", anchor="w", wraplength=380, justify="left")

    def paint_levels():
        for i, lb in enumerate(levels):
            lb.configure(text=("✓ " if i in lab.solved else "   ") + HackLab.TITLES[i],
                         bg=win.theme["accent"] if i == cur["n"] else win.theme["btn"],
                         fg=win.theme["accent_fg"] if i == cur["n"] else win.theme["btn_fg"])

    def show(n):
        cur["n"] = n
        s, material, _hint = lab.info(n)
        story.configure(text=s)
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", material)
        box.configure(state="disabled")
        entry.delete(0, "end")
        result.configure(text="Attempts so far: %d" % lab.attempts[n])
        paint_levels()

    def submit(_e=None):
        n = cur["n"]
        ok = lab.check(n, entry.get())
        if ok:
            result.configure(text="Correct! Level %d solved after %d attempt(s)." % (n + 1, lab.attempts[n]))
            try:
                with open(path, "w", encoding="utf-8") as f:
                    json.dump({"done": sorted(lab.solved)}, f)
            except OSError:
                pass
        else:
            result.configure(text="Denied. Attempts so far: %d" % lab.attempts[n])
        paint_levels()

    def hint():
        result.configure(text="Hint: " + lab.info(cur["n"])[2])

    def demo():
        if cur["n"] != 2:
            win.alert("Show me the attack", "This button belongs to level 3.")
            return
        pin, tries, secs = lab.demo_bruteforce()
        win.alert("Brute force", "Found PIN %s after %d tries in %.3f seconds.\nThat is why 4-digit PINs are weak." % (pin, tries, secs))

    skin.button(row, "Submit", submit, primary=True).pack(side="left", padx=(0, 6))
    skin.button(row, "Hint", hint).pack(side="left", padx=(0, 6))
    skin.button(row, "Show me the attack", demo).pack(side="left")
    result.pack(fill="x", pady=8)
    entry.bind("<Return>", submit)
    show(0)
    win.set_title("Hacking Lab")


def cmd_suitehelp(args=None):
    """suitehelp: every command of this suite that is switched ON for you right now (and the ones that are off)."""
    base = [("parrot", "Neon party parrot overlay"), ("reboot", "Warm reboot back to the bootloader"),
            ("hack", "Automated root-elevation attack on this session"), ("desktop", "Windows ME style desktop")]
    rows = base + [(n, h) for n, _f, h in SUITE_COMMANDS]
    try:
        live = terminal_run("help") or ""         # disabled plugin commands are removed from the shell, so `help` is the truth
    except Exception:
        live = ""
    on_now = set()
    for line in live.splitlines():
        if line.startswith("  ") and line.strip():
            on_now.add(line.split()[0].lower())
    on = [(n, h) for n, h in rows if n in on_now or not on_now]
    off = [n for n, _h in rows if on_now and n not in on_now]
    print("Suite commands enabled for you (%d of %d):" % (len(on), len(rows)))
    for n, h in on:
        print("  %-10s %s" % (n, h))
    if off:
        print()
        print("Switched off: " + ", ".join(off))
        print("Turn one on with: commands enable <plugin.py> <command>   (list: commands list)")
    apps = [a[0] for a in SUITE_APPS]
    print()
    print("Suite apps (desktop Launcher): " + ", ".join(apps))


# ----------------------------------------------------------------------------------------------- chat extras
# The messenger itself is part of the core (`chat`: users of this host and of paired hosts). A plugin cannot send
# messages for you (that is deliberate), so these extras READ: an overview, a live viewer and a small desktop app.
PEER_OK = re.compile(r"^[A-Za-z0-9]{1,32}(@[A-Za-z0-9-]{1,32})?$")


def chat_rows(text):
    """[(peer, unread, last line)] from the output of the `chat` command."""
    rows = []
    for line in str(text or "").splitlines():
        m = re.match(r"^(\S+)\s+(?:\((\d+) new\)\s+)?(.*)$", line)
        if not m or not PEER_OK.match(m.group(1)) or line.startswith(("No conversations", "chat:")):
            continue
        rows.append((m.group(1), int(m.group(2) or 0), m.group(3).strip()))
    return rows


def chat_overview_text(rows, legacy=0):
    if not rows and not legacy:
        return "No conversations yet.  Start one:  chat <user> <text>   (to another host: chat <user@host> <text>)"
    lines = []
    total = sum(r[1] for r in rows)
    lines.append("%d unread message%s in %d conversation%s" % (total, "" if total == 1 else "s", len(rows), "" if len(rows) == 1 else "s"))
    for peer, unread, last in sorted(rows, key=lambda r: -r[1]):
        lines.append("  %-22s %-9s %s" % (peer, "(%d new)" % unread if unread else "", last[:44]))
    if legacy:
        lines.append("  + %d note%s in the old mailbox: msg inbox" % (legacy, "" if legacy == 1 else "s"))
    lines.append("Read one:  chat <name>      Answer:  chat <name> <text>")
    return "\n".join(lines)


def cmd_inbox(args=None):
    """inbox: your unread messages at a glance (chat conversations, plus the older msg mailbox)."""
    rows = chat_rows(terminal_run("chat"))
    try:
        legacy = len(msg_read(_whoami()))
    except Exception:
        legacy = 0
    _say(chat_overview_text(rows, legacy))


def cmd_chatwatch(args=None):
    """chatwatch [name]: live view of your conversations (or one conversation); Enter stops. Reading marks it read."""
    peer = (args or [None])[0]
    if peer is not None and not PEER_OK.match(peer):
        _say("chatwatch: that is not a user name (user or user@host)")
        return

    def render():
        if peer:
            return "Conversation with %s\n\n%s" % (peer, _clean_block(terminal_run("chat " + peer)))
        return chat_overview_text(chat_rows(terminal_run("chat")))
    _live(render, 2.0)


def _clean_block(text):
    return "\n".join(_clean(line, 200) for line in str(text or "").splitlines())


def build_chatpeek(win):
    """Chat Peek: your conversations and the one you pick, refreshed every 2 seconds (read-only; write with `chat`)."""
    skin = _Skin(win)
    top = skin.frame(win.frame)
    top.pack(fill="both", expand=True, padx=10, pady=10)
    box = skin.add(tk.Listbox(top, width=26, relief="flat", highlightthickness=0, exportselection=False), "field")
    box.pack(side="left", fill="y")
    view = skin.add(tk.Text(top, wrap="word", relief="flat", font=win.mono_font, highlightthickness=0, state="disabled"), "field")
    view.pack(side="left", fill="both", expand=True, padx=(10, 0))
    hint = skin.label(win.frame, "To answer, use  chat <name> <text>  in a Terminal. A plugin cannot send messages for you.", "dim")
    hint.pack(anchor="w", padx=10, pady=(0, 8))
    state = {"rows": [], "peer": None}

    def show(text):
        view.configure(state="normal")
        view.delete("1.0", "end")
        view.insert("1.0", text)
        view.configure(state="disabled")

    def pick(_e=None):
        sel = box.curselection()
        if sel and sel[0] < len(state["rows"]):
            state["peer"] = state["rows"][sel[0]][0]
            tick(False)

    def tick(again=True):
        try:
            rows = chat_rows(win.run("chat"))
            state["rows"] = rows
            box.delete(0, "end")
            for peer, unread, _last in rows:
                box.insert("end", "%s%s" % (peer, "  (%d)" % unread if unread else ""))
            if state["peer"]:
                show(_clean_block(win.run("chat " + state["peer"])))
            else:
                show(chat_overview_text(rows))
        except Exception:
            show("(the messenger is not available)")
        if again:
            win.after(2000, tick)
    box.bind("<<ListboxSelect>>", pick)
    tick()
    win.set_title("Chat Peek")


# ----------------------------------------------------------------------------------------------- Paint (app)
PAINT_W, PAINT_H = 480, 320
PAINT_COLORS = ["#000000", "#7f7f7f", "#ffffff", "#ff3b30", "#ff9500", "#ffcc00", "#34c759", "#0a84ff", "#5e5ce6", "#af52de", "#8b5a2b"]
PAINT_TOOLS = [("pen", "Pen"), ("eraser", "Eraser"), ("line", "Line"), ("rect", "Rectangle"), ("oval", "Oval")]
PAINT_MAX_SHAPES = 400                    # bounded: a drawing is a list of shapes, drawn again for Save
PAINT_MAX_POINTS = 1500                   # numbers per freehand stroke
PAINT_CHUNK = 300                         # numbers per canvas line item (the browser desktop caps a coords call at 400)


def paint_points(shape):
    """The points (x, y, ...) a shape is made of, as a list of (x, y) pairs to join with straight lines."""
    p, kind = shape["p"], shape["t"]
    pts = [(p[i], p[i + 1]) for i in range(0, len(p) - 1, 2)]
    if kind in ("pen", "eraser", "line"):
        return pts if len(pts) > 1 else pts * 2
    if len(pts) < 2:
        return pts * 2
    (x0, y0), (x1, y1) = pts[0], pts[-1]
    if kind == "rect":
        return [(x0, y0), (x1, y0), (x1, y1), (x0, y1), (x0, y0)]
    import math
    cx, cy, rx, ry = (x0 + x1) / 2.0, (y0 + y1) / 2.0, abs(x1 - x0) / 2.0, abs(y1 - y0) / 2.0
    return [(cx + rx * math.cos(a * math.pi / 36), cy + ry * math.sin(a * math.pi / 36)) for a in range(73)]


def paint_bmp(shapes, width=PAINT_W, height=PAINT_H):
    """The drawing as a 24-bit BMP (white paper, round brushes): Photos and the Files app can show it."""
    import struct
    px = bytearray(b"\xff" * (width * height * 3))

    def stamp(cx, cy, r, rgb):
        r = max(0.5, r)
        for y in range(max(0, int(cy - r)), min(height, int(cy + r) + 1)):
            for x in range(max(0, int(cx - r)), min(width, int(cx + r) + 1)):
                if (x - cx) ** 2 + (y - cy) ** 2 <= r * r:
                    i = (y * width + x) * 3
                    px[i], px[i + 1], px[i + 2] = rgb[2], rgb[1], rgb[0]            # BMP stores blue, green, red
    for s in shapes[:PAINT_MAX_SHAPES]:
        try:
            rgb = tuple(int(s["c"][i:i + 2], 16) for i in (1, 3, 5))
        except (ValueError, TypeError, KeyError):
            continue
        r = max(1, int(s.get("w", 3))) / 2.0
        pts = paint_points(s)
        for (ax, ay), (bx, by) in zip(pts, pts[1:]):
            steps = max(1, int(max(abs(bx - ax), abs(by - ay)) / max(0.5, r / 2.0)))
            for k in range(steps + 1):
                stamp(ax + (bx - ax) * k / steps, ay + (by - ay) * k / steps, r, rgb)
    pad = (4 - (width * 3) % 4) % 4
    rows = b"".join(bytes(px[y * width * 3:(y + 1) * width * 3]) + b"\0" * pad for y in range(height - 1, -1, -1))
    head = b"BM" + struct.pack("<IHHI", 54 + len(rows), 0, 0, 54)
    head += struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(rows), 2835, 2835, 0, 0)
    return head + rows


def build_paint(win):
    skin = _Skin(win)
    st = {"tool": "pen", "color": "#000000", "size": 4, "shapes": [], "cur": None}
    bar = skin.frame(win.frame)
    bar.pack(fill="x", padx=8, pady=(8, 2))
    tool_btn = {}

    def pick_tool(name):
        st["tool"] = name
        for k, b in tool_btn.items():
            b.configure(text=("[ %s ]" if k == name else "%s") % dict(PAINT_TOOLS)[k])
        info()
    for key, label in PAINT_TOOLS:
        b = skin.button(bar, label, (lambda k=key: pick_tool(k)))
        b.pack(side="left", padx=2)
        tool_btn[key] = b
    cols = skin.frame(win.frame)
    cols.pack(fill="x", padx=8, pady=2)
    for c in PAINT_COLORS:
        sw = tk.Label(cols, text="   ", bg=c, width=2, cursor="hand2", relief="solid", borderwidth=1)
        sw.bind("<Button-1>", (lambda e, c=c: (st.update(color=c), info())))
        sw.pack(side="left", padx=2)
    size_row = skin.frame(win.frame)
    size_row.pack(fill="x", padx=8, pady=2)
    size_lbl = skin.label(size_row, "", "panel", font=("Helvetica", 12))

    def grow(d):
        st["size"] = max(1, min(30, st["size"] + d))
        info()
    skin.button(size_row, "−", lambda: grow(-1)).pack(side="left", padx=2)
    size_lbl.pack(side="left", padx=6)
    skin.button(size_row, "+", lambda: grow(1)).pack(side="left", padx=2)
    status = skin.label(win.frame, "", "dim", font=("Helvetica", 11))
    cv = tk.Canvas(win.frame, width=PAINT_W, height=PAINT_H, highlightthickness=0, bg="#ffffff")
    cv.pack(padx=8, pady=4)
    acts = skin.frame(win.frame)
    acts.pack(pady=(2, 4))
    status.pack(pady=(0, 8))

    def info():
        size_lbl.configure(text="Brush %d   Colour %s" % (st["size"], st["color"]))

    def draw_shape(s):
        """Canvas items for one shape; stored in s["ids"] so Undo can remove them."""
        pts = paint_points(s)
        flat = [v for pt in pts for v in pt]
        col = "#ffffff" if s["t"] == "eraser" else s["c"]
        ids = []
        if s["t"] in ("pen", "eraser") and len(s["p"]) <= 2:
            x, y, r = s["p"][0], s["p"][1], s["w"] / 2.0
            ids.append(cv.create_oval(x - r, y - r, x + r, y + r, fill=col, outline=""))
        else:
            for i in range(0, len(flat) - 2, PAINT_CHUNK - 2):
                part = flat[i:i + PAINT_CHUNK]
                if len(part) >= 4:
                    ids.append(cv.create_line(*part, fill=col, width=s["w"], capstyle="round", joinstyle="round"))
        s["ids"] = ids

    def erase_items(s):
        for i in s.get("ids", []):
            cv.delete(i)
        s["ids"] = []

    def press(e):
        if len(st["shapes"]) >= PAINT_MAX_SHAPES:
            status.configure(text="That is the most shapes one drawing can have (%d). Save it or Clear." % PAINT_MAX_SHAPES)
            return
        x, y = max(0, min(PAINT_W, e.x)), max(0, min(PAINT_H, e.y))
        s = {"t": st["tool"], "c": st["color"], "w": st["size"], "p": [x, y]}
        st["cur"] = s
        st["shapes"].append(s)
        draw_shape(s)

    def motion(e):
        s = st["cur"]
        if s is None:
            return
        x, y = max(0, min(PAINT_W, e.x)), max(0, min(PAINT_H, e.y))
        if s["t"] in ("pen", "eraser"):
            if len(s["p"]) >= PAINT_MAX_POINTS:
                return
            s["p"] += [x, y]
        else:
            s["p"] = s["p"][:2] + [x, y]
        erase_items(s)
        draw_shape(s)

    def release(e):
        st["cur"] = None

    cv.bind("<Button-1>", press)
    cv.bind("<B1-Motion>", motion)
    cv.bind("<ButtonRelease-1>", release)

    def undo():
        st["cur"] = None
        if st["shapes"]:
            erase_items(st["shapes"].pop())

    def clear():
        st["cur"] = None
        for s in st["shapes"]:
            erase_items(s)
        st["shapes"] = []
        status.configure(text="Cleared.")

    def save():
        if not st["shapes"]:
            status.configure(text="Nothing to save yet.")
            return
        try:
            desk = os.path.join(user_home(), "Desktop")
            os.makedirs(desk, exist_ok=True)
            name = "painting-%s.bmp" % time.strftime("%Y%m%d-%H%M%S")
            with open(os.path.join(desk, name), "wb") as f:
                f.write(paint_bmp(st["shapes"]))
            status.configure(text="Saved to Desktop/%s (open it in Photos)" % name)
        except OSError as e:
            status.configure(text="Could not save: %s" % e)
    skin.button(acts, "Undo", undo).pack(side="left", padx=4)
    skin.button(acts, "Clear", clear).pack(side="left", padx=4)
    skin.button(acts, "Save to Desktop", save, primary=True).pack(side="left", padx=4)
    pick_tool("pen")
    status.configure(text="Draw with the mouse. Pick a tool, a colour and a brush size.")
    win.set_title("Paint")


# ----------------------------------------------------------------------------------------------- registration
SUITE_COMMANDS = [
    ("sysinfo", cmd_sysinfo, "A neofetch-style screen: user, Python, uptime, threads"),
    ("top", cmd_top, "Live view of what is running (Enter stops)"),
    ("calc", cmd_calc, "Calculator: calc 2*(3+4)  or  calc  for a prompt"),
    ("cal", cmd_cal, "Calendar: cal [month [year]]  |  cal year <year>"),
    ("clock", cmd_clock, "Big live clock (Enter stops)  |  clock timer <seconds>"),
    ("msg", cmd_msg, "Quick notes between accounts: msg <user> <text> | msg inbox | msg users  (the full messenger is `chat`)"),
    ("inbox", cmd_inbox, "Your unread chat messages at a glance"),
    ("chatwatch", cmd_chatwatch, "Live view of your chat conversations: chatwatch [name]  (Enter stops)"),
    ("fortune", cmd_fortune, "A random programmer's saying"),
    ("cowsay", cmd_cowsay, "A cow (or  -f tux) says your text"),
    ("matrix", cmd_matrix, "Falling green code (Enter stops)"),
    ("snake", cmd_snake, "The snake game (keys or turn mode)"),
    ("tetris", cmd_tetris, "Tetris (keys or turn mode)"),
    ("doom", cmd_doom, "A first-person shooter drawn with text, an original ray-caster (keys or turn mode)"),
    ("backup", cmd_backup, "Zip your home folder to Desktop/backup-<time>.zip"),
    ("restore", cmd_restore, "Unpack a backup into restored/<time> (--here: into your home)"),
    ("schedule", cmd_schedule, "Run a command later: schedule add 5m backup | list | cancel <id> | log"),
    ("suitehelp", cmd_suitehelp, "List every suite command that is enabled for you"),
]
SUITE_APPS = [
    ("Calculator", build_calculator, "\U0001F9EE", "#ff9f0a", (320, 440)),
    ("Clock", build_clock, "⏰", "#5e5ce6", (400, 560)),
    ("Notes", build_notes, "\U0001F4DD", "#ffd60a", (620, 440)),
    ("Activity Monitor", build_monitor, "\U0001F4CA", "#30d158", (620, 420)),
    ("Snake", build_snake, "\U0001F40D", "#34c759", (470, 440)),
    ("Doom", build_doom, "\U0001F47E", "#b71c1c", (520, 470)),
    ("Hacking Lab", build_lab, "\U0001F575", "#ff375f", (640, 440)),
    ("Chat Peek", build_chatpeek, "\U0001F4AC", "#0a84ff", (640, 420)),
    ("Paint", build_paint, "\U0001F3A8", "#ff453a", (510, 560)),
]


def register_suite_extras():
    for name, fn, help_text in SUITE_COMMANDS:
        try:
            register_command(name, fn, help_text)
        except Exception as e:
            print("Suite: could not register '%s': %s" % (name, e))
    if tk is not None:
        for name, builder, icon, color, size in SUITE_APPS:
            try:
                register_app(name, builder, icon=icon, color=color, size=size)
            except NameError:
                break                                  # run outside `pm flash`: no apps here
            except Exception as e:
                print("Suite: could not register app '%s': %s" % (name, e))
    try:
        unread = len(msg_read(_whoami()))
        if unread:
            print("[msg] You have %d unread message(s). Read them with: msg inbox" % unread)
    except Exception:
        pass
    try:
        waiting = sum(r[1] for r in chat_rows(terminal_run("chat")))
        if waiting:
            print("[chat] You have %d unread chat message(s). See them with: inbox" % waiting)
    except Exception:
        pass


register_suite_extras()
