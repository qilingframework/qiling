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
import struct
import sys

import pefile

from typing import Iterable, Mapping, Optional, Sequence

DEFAULT_DLLS = ('ntdll.dll', 'kernelbase.dll', 'kernel32.dll', 'msvcrt.dll', 'ucrtbase.dll', 'vcruntime140.dll', 'apisetschema.dll', 'user32.dll', 'win32u.dll', 'gdi32.dll', 'advapi32.dll', 'sechost.dll',
                'combase.dll', 'coml2.dll', 'dnsapi.dll', 'iphlpapi.dll', 'netapi32.dll', 'netutils.dll', 'nsi.dll', 'ole32.dll', 'rpcrt4.dll',
                'secur32.dll', 'shcore.dll', 'shell32.dll', 'shlwapi.dll', 'ws2_32.dll',
                # used by programs that install devices and services
                'msvcr90.dll', 'newdev.dll', 'setupapi.dll',
                # loaded by user32 for the programs that use it
                'imm32.dll')

MANIFEST_NAME = 'wine-overlay.json'


def sha256_of(path: str) -> str:
    digest = hashlib.sha256()

    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            digest.update(chunk)

    return digest.hexdigest()


# the debug runtimes that programs built in debug mode import, which Wine does not have, and the Wine DLL that each one stands for
CRT_ALIASES = {'ucrtbased.dll': 'ucrtbase.dll', 'vcruntime140d.dll': 'vcruntime140.dll'}

# what the debug runtime has and the release one does not: reporting a failed assertion, which here does nothing (xor eax, eax; ret)
CRT_DEBUG_FUNCTIONS = {'ucrtbased.dll': ('_CrtDbgReport', '_CrtDbgReportW')}


def export_names(path: str) -> list:
    """The names a PE file exports"""

    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories([pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])

    return [symbol.name.decode() for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols if symbol.name]


def forwarder_dll(target: str, forwarded: Sequence[str], functions: Sequence[str]) -> bytes:
    """A PE DLL that exports `forwarded` as forwarders to the DLL `target` and `functions` as code that returns zero.

    Built by hand: one section, which holds the code and the export directory, and nothing that needs relocating.
    """

    names = sorted(set(forwarded) | set(functions))    # the export name table has to be in this order
    stub = b'\x31\xc0\xc3'                            # xor eax, eax; ret

    section_rva, header_size = 0x1000, 0x400
    code = b''.join(stub + b'\x90' * 5 for _ in functions)
    code_rva = {name: section_rva + 8 * i for i, name in enumerate(functions)}

    export_rva = section_rva + len(code)
    count = len(names)
    functions_rva = export_rva + 40
    names_rva = functions_rva + 4 * count
    ordinals_rva = names_rva + 4 * count
    strings_rva = ordinals_rva + 2 * count

    module = os.path.splitext(target)[0]
    strings = bytearray()
    name_rvas, function_rvas = [], []

    dll_name_rva = strings_rva
    strings += b'forwarder.dll\x00'

    for name in names:
        name_rvas.append(strings_rva + len(strings))
        strings += name.encode() + b'\x00'

        if name in code_rva:
            function_rvas.append(code_rva[name])
        else:
            # a forwarder is the RVA of a string inside the export directory
            function_rvas.append(strings_rva + len(strings))
            strings += f'{module}.{name}'.encode() + b'\x00'

    directory = struct.pack('<IIHHIIIIIII', 0, 0, 0, 0, dll_name_rva, 1, count, count, functions_rva, names_rva, ordinals_rva)
    directory += struct.pack(f'<{count}I', *function_rvas) + struct.pack(f'<{count}I', *name_rvas) + struct.pack(f'<{count}H', *range(count))
    directory += bytes(strings)

    # the export directory has to be inside the data directory that names it, so forwarders are told apart from code
    export_size = len(directory)
    section = (code + directory).ljust((len(code + directory) + 0xfff) & ~0xfff, b'\x00')

    optional = struct.pack('<HBBIIIIIQIIHHHHHHIIIIHHQQQQII', 0x20b, 14, 0, len(section), 0, 0, 0, section_rva, 0x180000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0,
                           section_rva + len(section), header_size, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)

    directories = struct.pack('<II', export_rva, export_size) + b'\x00' * 8 * 15

    coff = struct.pack('<HHIIIHH', 0x8664, 1, 0, 0, 0, len(optional) + len(directories), 0x2022)    # executable, large address aware, DLL
    section_header = struct.pack('<8sIIIIIIHHI', b'.text', len(section), section_rva, len(section), header_size, 0, 0, 0, 0, 0x60000020)

    dos = b'MZ' + b'\x00' * 58 + struct.pack('<I', 0x40)
    headers = dos + b'PE\x00\x00' + coff + optional + directories + section_header

    return headers.ljust(header_size, b'\x00') + section


def collect(wine_dir: str, rootfs: str, dlls: Iterable[str], wine_version: str, expect: Optional[Mapping[str, str]] = None, nls_dir: Optional[str] = None,
            extra: Iterable[str] = (), crt_aliases: bool = False) -> dict:
    """Copy the requested Wine DLLs, and the NLS files if there is a directory of them, into the rootfs and
    return the manifest that was written.

    `extra` are other files to copy by their own names (a DLL that Wine's depend on and that is not part of it, such as zlib1.dll), and
    `crt_aliases` makes the debug runtimes (ucrtbased.dll, vcruntime140d.dll) out of forwarders to Wine's release ones.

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

    files += [(os.path.basename(path), path) for path in extra]

    missing = [name for name, path in files if not os.path.isfile(path)]
    if missing:
        raise FileNotFoundError(f'not found in {source}: {", ".join(missing)}')

    hashes = {name: sha256_of(path) for name, path in files}

    # name -> content of the files that are made here
    generated = {}

    if crt_aliases:
        for alias, target in CRT_ALIASES.items():
            generated[alias] = forwarder_dll(target, export_names(os.path.join(source, target)), CRT_DEBUG_FUNCTIONS.get(alias, ()))

        hashes.update({name: hashlib.sha256(data).hexdigest() for name, data in generated.items()})

    if expect is not None:
        wrong = [name for name, digest in hashes.items() if expect.get(name) != digest]
        if wrong:
            raise ValueError(f'does not match the pinned Wine build: {", ".join(wrong)}')

    windir = os.path.join(rootfs, 'Windows')
    sysdir = os.path.join(windir, 'System32')
    os.makedirs(sysdir, exist_ok=True)

    # file names are case insensitive for the guest, so drop variants of any case, and the cache
    # Qiling keeps of the dll it replaces
    names = [name for name, _ in files] + list(generated)
    replaced = {name.casefold() for name in names} | {f'{name}.cache2'.casefold() for name in names}

    for entry in os.listdir(sysdir):
        if entry.casefold() in replaced:
            os.remove(os.path.join(sysdir, entry))

    for name, path in files:
        shutil.copyfile(path, os.path.join(sysdir, name))

    for name, data in generated.items():
        with open(os.path.join(sysdir, name), 'wb') as f:
            f.write(data)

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
    parser.add_argument('--extra-dll', action='append', default=[], help='another file to copy by its name, e.g. the zlib1.dll that Wine\'s user32 imports (libz-mingw-w64)')
    parser.add_argument('--crt-aliases', action='store_true', help='also make ucrtbased.dll and vcruntime140d.dll, forwarders to the release runtimes of Wine')
    parser.add_argument('--expect', help='JSON file mapping dll names to the sha256 of the pinned Wine build')

    args = parser.parse_args(argv)

    expect = None
    if args.expect:
        with open(args.expect) as f:
            expect = json.load(f)['files']

    try:
        manifest = collect(args.wine_dir, args.rootfs, args.dll or DEFAULT_DLLS, args.wine_version, expect, args.nls_dir, args.extra_dll, args.crt_aliases)
    except (FileNotFoundError, ValueError) as ex:
        print(f'error: {ex}', file=sys.stderr)
        return 1

    for name, digest in manifest['files'].items():
        print(f'{digest}  {name}')

    return 0


if __name__ == '__main__':
    sys.exit(main())
