#!/usr/bin/env python3
"""Fetch Microsoft's two CTL cabinets into a cache outside the repository, and refuse unpinned bytes.

`authrootstl.cab` (the trusted-root program) and `disallowedcertstl.cab` (the blocklist) are the
fixtures milestone M7 of ROADMAP.md is accepted by. They are Microsoft's files and their terms are
not established, so, like the PKITS corpus (`tools/fetch_pkits.py`), they are never copied into this
tree. They live in:

    $PKIX_CTL_DIR                           when set
    %LOCALAPPDATA%\\pkix\\ctl                on Windows
    $XDG_CACHE_HOME/pkix/ctl or ~/.cache/pkix/ctl elsewhere

The URLs are **plain HTTP** (the only published form `trustatlas/tools/collect_ctl.py` found), so
the pins below are the only integrity check the download gets until `ctl.signed_by_microsoft()`
exists. They are the bytes `trustatlas` pinned on 2026-11-07, re-fetched and found identical on
2026-11-14. Microsoft republishes these files; when it does, the download is refused rather than
used, and `--from PATH` imports a copy of the pinned bytes kept elsewhere (for instance
trustatlas's capture). A test corpus that can change under the tests reports the weather.

Standard library only. `python tools/fetch_ctl.py` fetches; `--check` verifies the cache without
touching the network; `--where` prints the cache directory.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import pathlib
import sys
import tempfile
import urllib.request

BASE = "http://www.download.windowsupdate.com/msdownload/update/v3/static/trustedr/en/"
# filename: (size, sha256), measured 2026-11-07 by trustatlas and again 2026-11-14 here.
PINS = {
    "authrootstl.cab": (
        80_353,
        "c0aa761fb7d8d1e4449a899027f1157cf1169624110050ab6b3d316ba61f908c",
    ),
    "disallowedcertstl.cab": (
        5_652,
        "1f2719b100fcc59601f0dbb286aea5034e05bae881425792a115106e244a0ed0",
    ),
}
ENV = "PKIX_CTL_DIR"


def cache_dir() -> pathlib.Path:
    """Where the cabinets live: never inside the repository."""
    override = os.environ.get(ENV)
    if override:
        return pathlib.Path(override)
    local = os.environ.get("LOCALAPPDATA")
    if sys.platform == "win32" and local:
        return pathlib.Path(local) / "pkix" / "ctl"
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = pathlib.Path(xdg) if xdg else pathlib.Path.home() / ".cache"
    return base / "pkix" / "ctl"


def path_of(name: str) -> pathlib.Path:
    return cache_dir() / name


def verify(path: pathlib.Path, name: str) -> str | None:
    """None when `path` holds the pinned bytes for `name`, else why not."""
    size, sha256 = PINS[name]
    if not path.is_file():
        return f"{path} does not exist"
    actual = path.stat().st_size
    if actual != size:
        return f"{path} is {actual} octets, pinned {size}"
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != sha256:
        return f"{path} has sha256 {digest}, pinned {sha256}"
    return None


def _store(data: bytes, name: str) -> None:
    target = path_of(name)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".ctl-", suffix=".part")
    partial = pathlib.Path(tmp)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
        problem = verify(partial, name)
        if problem is not None:
            raise SystemExit(f"refused {name}: {problem}")
        partial.replace(target)
    finally:
        partial.unlink(missing_ok=True)


def fetch(name: str) -> None:
    size, _ = PINS[name]
    # S310: the URL is the fixed constant above plus a key of PINS, never a caller's string.
    request = urllib.request.Request(BASE + name, headers={"User-Agent": "pkix-fetch-ctl/1"})  # noqa: S310
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310
        _store(response.read(size + 1), name)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="verify the cached copies only")
    parser.add_argument("--where", action="store_true", help="print the cache directory and exit")
    parser.add_argument(
        "--from",
        dest="source",
        type=pathlib.Path,
        help="import pinned copies from this directory instead of downloading",
    )
    args = parser.parse_args(argv)
    if args.where:
        print(cache_dir())
        return 0
    status = 0
    for name, (size, sha256) in PINS.items():
        problem = verify(path_of(name), name)
        if problem is None:
            print(f"ok {path_of(name)} ({size} octets, sha256 {sha256})")
            continue
        if args.check:
            print(problem, file=sys.stderr)
            status = 1
            continue
        if args.source is not None:
            _store((args.source / name).read_bytes(), name)
        else:
            fetch(name)
        print(f"stored {path_of(name)} ({size} octets, sha256 {sha256})")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
