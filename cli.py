"""Animated, colorful terminal interface. Run with: py cli.py"""
import os
import sys
import threading
import time

from core import TOOLS

RAINBOW = [196, 208, 226, 46, 51, 39, 129, 201]
LEVELS = {"ALERT": 196, "WARN": 214, "OK": 46, "INFO": 255}
BANNER = [r"  ____ __   __ ____  _____ ____  ",
          r" / ___|\ \ / /| __ )| ____|  _ \ ",
          r"| |     \ V / |  _ \|  _| | |_) |",
          r"| |___   | |  | |_) | |___|  _ < ",
          r" \____|  |_|  |____/|_____|_| \_\ "]


def c(text, color):
    return f"\033[1;38;5;{color}m{text}\033[0m"


def banner():
    for phase in range(12):
        print("\033[2J\033[H", end="")
        for i, line in enumerate(BANNER):
            print(c(line, RAINBOW[(i + phase) % len(RAINBOW)]))
        time.sleep(0.07)


def run(function, args):
    result = []

    def job():
        try:
            result.extend(function(*args))
        except Exception as err:
            result.append(("ALERT", f"Error: {err}"))

    thread = threading.Thread(target=job, daemon=True)
    thread.start()
    i = 0
    while thread.is_alive():
        wheel = "|/-\\"[i % 4]
        bar = c("=" * (i % 30) + ">", RAINBOW[i % len(RAINBOW)])
        print(f"\r {wheel} Working {bar}\033[K", end="", flush=True)
        time.sleep(0.08)
        i += 1
    print("\r\033[K", end="")
    return result


def main():
    os.system("")  # turns on ANSI colors in cmd
    sys.stdout.reconfigure(errors="replace")
    while True:
        banner()
        for i, (name, _, _) in enumerate(TOOLS, 1):
            print(c(f"  [{i}] {name}", RAINBOW[i % len(RAINBOW)]))
            time.sleep(0.04)
        print(c("  [0] Exit", 244))
        choice = input(c("\n  Choose > ", 226)).strip()
        if choice == "0":
            return
        if not choice.isdigit() or not 1 <= int(choice) <= len(TOOLS):
            continue
        name, function, labels = TOOLS[int(choice) - 1]
        print(c(f"\n  <<< {name} >>>", 201))
        args = [input(c(f"  {label}: ", 51)).strip().strip('"') for label in labels]
        rows = run(function, args)
        for level, text in rows:
            # Strip control characters so file contents cannot drive the terminal.
            safe = "".join(ch for ch in text if ch.isprintable())
            print(c(f"  [{level}] {safe}", LEVELS[level]))
            time.sleep(0.03)
        target = input(c("\n  Save report as (Enter to skip): ", 244)).strip()
        if target:
            try:
                with open(target, "x", encoding="utf-8") as f:
                    f.writelines(f"[{lv}] {tx}\n" for lv, tx in rows)
            except OSError as err:
                print(c(f"  Could not save: {err}", 196))
                input("  Press Enter...")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\033[0m\nGoodbye.")
