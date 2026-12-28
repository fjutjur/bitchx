#!/usr/bin/env python3
"""Run from a build with --with-plugins=abot,acro,fserv (or all)."""
import ctypes
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

build = Path(sys.argv[1]).resolve()
binary = build / "source/BitchX"
suffix = next(line.split("=", 1)[1].strip()
              for line in (build / "dll/Makefile").read_text().splitlines()
              if line.startswith("SHLIB_SUFFIX ="))


class Score(ctypes.Structure):
    _fields_ = [("next", ctypes.c_void_p), ("nick", ctypes.c_char_p),
                ("score", ctypes.c_ulong)]


def module(path):
    return build / "dll" / (path + suffix)


def run(home):
    commands = f"""/loaddll {module('abot/autobot')}
/rbot Somebot
/loaddll {module('fserv/fserv')}
/set fserv_filename list.txt
/fsload {home}/music
/fslist
/fssave
/quit
"""
    result = subprocess.run([binary, "-d", "-N", "-A", "-q", "review", "127.0.0.1:1"],
                            cwd=home, env=dict(HOME=str(home), TERM="xterm", PATH=os.environ["PATH"]),
                            input=commands.encode(), stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=15, check=True)
    if b"Removing Abot entry" not in result.stdout or b"found 1 files" not in result.stdout:
        raise AssertionError(result.stdout[-2000:])


with tempfile.TemporaryDirectory(prefix="bx-write-") as tmp:
    home = Path(tmp).resolve()
    data = home / ".BitchX"
    data.mkdir()
    (home / "music").mkdir()
    (home / "music/check.mp3").write_bytes((bytes.fromhex("fffb9000") + bytes(413)) * 3)
    abot, fserv, listing, score = (data / "abots.sav", data / "fserv.sav",
                                   home / "list.txt", data / "acro.score")
    # Call the score writer directly without starting a game.
    write = ctypes.CDLL(str(module("acro/acro"))).write_scores
    write.argtypes = [ctypes.POINTER(Score)]
    entry = Score(None, b"Guest", 42)
    seed = b"Somebot!user@loop.test,test,*\n"
    old = Path.cwd()
    try:
        os.chdir(home)
        for link in ("regular", "symlink", "hardlink"):
            for path in (abot, fserv, listing, score):
                if path.exists():
                    path.unlink()
                target = path.with_suffix("." + link)
                target.write_bytes(seed)
                if link == "symlink":
                    path.symlink_to(target)
                elif link == "hardlink":
                    os.link(target, path)
                elif path == abot:
                    path.write_bytes(seed)
                    path.chmod(0o644)
            run(home)
            saved = write(ctypes.byref(entry))
            if link == "regular":
                if not (saved == 1 and score.read_bytes() == b"Guest,42\n"):
                    raise AssertionError
                if abot.read_bytes() or not fserv.read_bytes().startswith(b"fserv "):
                    raise AssertionError
                if b"check.mp3" not in listing.read_bytes():
                    raise AssertionError
                for path in (abot, fserv, listing, score):
                    if stat.S_IMODE(path.stat().st_mode) != 0o600:
                        raise AssertionError(path)
            else:
                if saved != 0:
                    raise AssertionError
                for path in (abot, fserv, listing, score):
                    if not (path.read_bytes() == path.with_suffix("." + link).read_bytes() == seed):
                        raise AssertionError
    finally:
        os.chdir(old)
print("PASS abot, acro and fserv private writes and link refusal")
