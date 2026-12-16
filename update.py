from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="update the emulator from a decrypted executable or payload")
    parser.add_argument("exe", nargs="?", help="decrypted executable or raw payload; prompted for if omitted")
    parser.add_argument("--profile", help="optional external profile")
    parser.add_argument("--live", help="optional live executable on disk")
    parser.add_argument("--level", type=int, default=19, help="zstandard compression level")
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--no-test", action="store_true")
    args = parser.parse_args()
    if os.name != "nt":
        print("error: update requires windows, powershell, python zstandard, and visual studio for builds", file=sys.stderr)
        return 1
    try:
        import zstandard
    except ImportError:
        print("info: installing the required zstandard package", flush=True)
        try:
            result = subprocess.run([sys.executable, "-m", "pip", "install", "zstandard"], check=False)
        except OSError as error:
            print(f"error: could not install zstandard: {error}", file=sys.stderr)
            return 1
        if result.returncode:
            print("error: zstandard installation failed", file=sys.stderr)
            return result.returncode
    command = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(Path(__file__).resolve().with_name("retarget.ps1"))]
    if args.exe:
        command.extend(["-exe", args.exe])
    if args.profile:
        command.extend(["-profile", args.profile])
    if args.live:
        command.extend(["-live", args.live])
    command.extend(["-level", str(args.level)])
    if args.skip_build:
        command.append("-skip_build")
    if args.no_test:
        command.append("-no_test")
    try:
        return subprocess.run(command, check=False).returncode
    except OSError as error:
        print(f"error: could not start powershell: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
