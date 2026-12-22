#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""Overlay Wine's builtin x86-64 PE DLLs onto an emulated Windows rootfs.

Wine's DLLs are not distributed with Qiling. Point this script at a Wine installation or an
extracted Wine package (the directory that holds `x86_64-windows`), for example the content of
Debian's `libwine` package under usr/lib/x86_64-linux-gnu/wine, and at the rootfs to modify:

    python examples/scripts/winecollector.py --wine-dir <dir> --wine-version 10.0 \\
        --nls-dir <dir of the nls files> --rootfs examples/rootfs/x8664_windows --expect examples/scripts/wine-10.0-debian.json

The DLLs replace same-named files in <rootfs>/Windows/System32, together with the stale
`<name>.cache2` files Qiling keeps next to them. With --nls-dir the NLS files of Wine, the data of its locale
support, are copied there too. A manifest with the Wine version and the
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

DEFAULT_DLLS = ('ntdll.dll', 'kernelbase.dll', 'kernel32.dll', 'msvcrt.dll', 'ucrtbase.dll', 'vcruntime140.dll', 'apisetschema.dll')

MANIFEST_NAME = 'wine-overlay.json'


def sha256_of(path: str) -> str:
    digest = hashlib.sha256()

    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            digest.update(chunk)

    return digest.hexdigest()


def collect(wine_dir: str, rootfs: str, dlls: Iterable[str], wine_version: str, expect: Optional[Mapping[str, str]] = None, nls_dir: Optional[str] = None) -> dict:
    """Copy the requested Wine DLLs, and the NLS files if there is a directory of them, into the rootfs and
    return the manifest that was written.

    Everything is checked before the rootfs is touched: a missing file, or one whose hash differs from the
    pinned `expect` mapping (name -> sha256), leaves the rootfs unchanged.
    """

    source = os.path.join(wine_dir, 'x86_64-windows')
    if not os.path.isdir(source):
        source = wine_dir

    # (name, path) of every file to copy
    files = [(name, os.path.join(source, name)) for name in dlls]

    if nls_dir is not None:
        if not os.path.isdir(nls_dir):
            raise FileNotFoundError(f'not a directory: {nls_dir}')

        files += [(name, os.path.join(nls_dir, name)) for name in sorted(os.listdir(nls_dir)) if name.casefold().endswith('.nls')]

    missing = [name for name, path in files if not os.path.isfile(path)]
    if missing:
        raise FileNotFoundError(f'not found in {source}: {", ".join(missing)}')

    hashes = {name: sha256_of(path) for name, path in files}

    if expect is not None:
        wrong = [name for name, digest in hashes.items() if expect.get(name) != digest]
        if wrong:
            raise ValueError(f'does not match the pinned Wine build: {", ".join(wrong)}')

    windir = os.path.join(rootfs, 'Windows')
    sysdir = os.path.join(windir, 'System32')
    os.makedirs(sysdir, exist_ok=True)

    # file names are case insensitive for the guest, so drop variants of any case, and the cache
    # Qiling keeps of the dll it replaces
    replaced = {name.casefold() for name, _ in files} | {f'{name}.cache2'.casefold() for name, _ in files}

    for entry in os.listdir(sysdir):
        if entry.casefold() in replaced:
            os.remove(os.path.join(sysdir, entry))

    for name, path in files:
        shutil.copyfile(path, os.path.join(sysdir, name))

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
    parser.add_argument('--nls-dir', help="directory of Wine's nls files (usr/share/wine/nls in Debian's libwine), which Wine needs for its locale")
    parser.add_argument('--expect', help='JSON file mapping dll names to the sha256 of the pinned Wine build')

    args = parser.parse_args(argv)

    expect = None
    if args.expect:
        with open(args.expect) as f:
            expect = json.load(f)['files']

    try:
        manifest = collect(args.wine_dir, args.rootfs, args.dll or DEFAULT_DLLS, args.wine_version, expect, args.nls_dir)
    except (FileNotFoundError, ValueError) as ex:
        print(f'error: {ex}', file=sys.stderr)
        return 1

    for name, digest in manifest['files'].items():
        print(f'{digest}  {name}')

    return 0


if __name__ == '__main__':
    sys.exit(main())
