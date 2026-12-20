#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""Overlay Wine's builtin x86-64 PE DLLs onto an emulated Windows rootfs.

Wine's DLLs are not distributed with Qiling. Point this script at a Wine installation or an
extracted Wine package (the directory that holds `x86_64-windows`), for example the content of
Debian's `libwine` package under usr/lib/x86_64-linux-gnu/wine, and at the rootfs to modify:

    python examples/scripts/winecollector.py --wine-dir <dir> --wine-version 10.0 \\
        --rootfs examples/rootfs/x8664_windows --expect examples/scripts/wine-10.0-debian.json

The DLLs replace same-named files in <rootfs>/Windows/System32, together with the stale
`<name>.cache2` files Qiling keeps next to them. A manifest with the Wine version and the
SHA-256 of every file is written to <rootfs>/Windows/wine-overlay.json.

Wine is licensed under the LGPL; keep the overlay out of the repository.
"""

import argparse
import hashlib
import json
import os
import shutil
import sys

from typing import Iterable, Mapping, Optional

DEFAULT_DLLS = ('ntdll.dll', 'kernelbase.dll', 'kernel32.dll')

MANIFEST_NAME = 'wine-overlay.json'


def sha256_of(path: str) -> str:
    digest = hashlib.sha256()

    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            digest.update(chunk)

    return digest.hexdigest()


def collect(wine_dir: str, rootfs: str, dlls: Iterable[str], wine_version: str, expect: Optional[Mapping[str, str]] = None) -> dict:
    """Copy the requested Wine DLLs into the rootfs and return the manifest that was written.

    Everything is checked before the rootfs is touched: a missing DLL, or one whose hash differs
    from the pinned `expect` mapping (name -> sha256), leaves the rootfs unchanged.
    """

    dlls = tuple(dlls)

    source = os.path.join(wine_dir, 'x86_64-windows')
    if not os.path.isdir(source):
        source = wine_dir

    missing = [name for name in dlls if not os.path.isfile(os.path.join(source, name))]
    if missing:
        raise FileNotFoundError(f'not found in {source}: {", ".join(missing)}')

    hashes = {name: sha256_of(os.path.join(source, name)) for name in dlls}

    if expect is not None:
        wrong = [name for name, digest in hashes.items() if expect.get(name) != digest]
        if wrong:
            raise ValueError(f'does not match the pinned Wine build: {", ".join(wrong)}')

    windir = os.path.join(rootfs, 'Windows')
    sysdir = os.path.join(windir, 'System32')
    os.makedirs(sysdir, exist_ok=True)

    # file names are case insensitive for the guest, so drop variants of any case, and the cache
    # Qiling keeps of the dll it replaces
    replaced = {name.casefold() for name in dlls} | {f'{name}.cache2'.casefold() for name in dlls}

    for entry in os.listdir(sysdir):
        if entry.casefold() in replaced:
            os.remove(os.path.join(sysdir, entry))

    for name in dlls:
        shutil.copyfile(os.path.join(source, name), os.path.join(sysdir, name))

    manifest = {'wine_version': wine_version, 'files': hashes}

    with open(os.path.join(windir, MANIFEST_NAME), 'w') as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write('\n')

    return manifest


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description="Overlay Wine's builtin x86-64 PE DLLs onto a Qiling Windows rootfs")
    parser.add_argument('--wine-dir', required=True, help='directory that holds x86_64-windows, or the DLL directory itself')
    parser.add_argument('--rootfs', required=True, help='Windows rootfs to modify, e.g. examples/rootfs/x8664_windows')
    parser.add_argument('--wine-version', required=True, help='Wine version recorded in the manifest')
    parser.add_argument('--dll', action='append', help=f'dll to copy; repeatable (default: {", ".join(DEFAULT_DLLS)})')
    parser.add_argument('--expect', help='JSON file mapping dll names to the sha256 of the pinned Wine build')

    args = parser.parse_args(argv)

    expect = None
    if args.expect:
        with open(args.expect) as f:
            expect = json.load(f)['files']

    try:
        manifest = collect(args.wine_dir, args.rootfs, args.dll or DEFAULT_DLLS, args.wine_version, expect)
    except (FileNotFoundError, ValueError) as ex:
        print(f'error: {ex}', file=sys.stderr)
        return 1

    for name, digest in manifest['files'].items():
        print(f'{digest}  {name}')

    return 0


if __name__ == '__main__':
    sys.exit(main())
