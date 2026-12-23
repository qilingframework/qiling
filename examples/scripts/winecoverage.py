#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""Measure how far programs run in shim mode and in Wine mode.

Every program of the corpus runs once per mode, each in a subprocess with a timeout, and the table that comes out has the
exit state, the instructions executed and the first API (shim mode) or syscall (Wine mode) that is not implemented.

    winecoverage.py --rootfs <stock rootfs> --wine-rootfs <rootfs with the Wine overlay> [--corpus <dir of exes>] [--timeout 120]

The corpus is the .exe files of `<rootfs>/bin` unless a directory is given. Run it from the root of the repository.
"""

import argparse
import json
import logging
import os
import subprocess
import sys

from typing import Optional

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# the programs that need a runtime that this does not provide, or do not end by themselves
DEFAULT_SKIP = ()


def run_child(path: str, rootfs: str, wine: bool, timeout: int) -> dict:
    """Run one program in this process and describe how it went"""

    sys.path.insert(0, ROOT)

    from qiling import Qiling
    from qiling.const import QL_VERBOSE

    class Collect(logging.Handler):
        def __init__(self) -> None:
            super().__init__(logging.WARNING)
            self.unimplemented = None

        def emit(self, record: logging.LogRecord) -> None:
            text = record.getMessage()

            if self.unimplemented is None and 'not implemented' in text:
                self.unimplemented = text.replace('NT syscall ', '').replace('api ', '').split(' is not implemented')[0].strip()

    profile = {'WINE': {'enabled': 'true'}} if wine else {}
    result = {'state': 'ok', 'instructions': 0, 'first_missing': '', 'exit_code': None}

    try:
        ql = Qiling([path], rootfs, verbose=QL_VERBOSE.OFF, profile=profile)
    except Exception as e:
        return {**result, 'state': f'load error: {type(e).__name__}'}

    collect = Collect()
    ql.log.addHandler(collect)

    count = [0]

    def tick(ql, address, size) -> None:
        count[0] += 1

    ql.hook_code(tick)

    try:
        ql.run(timeout=timeout * 1_000_000)
    except Exception as e:
        # where the emulation died: the image and offset of the instruction it could not run
        pc = ql.arch.regs.arch_pc
        where = next((f'{os.path.basename(image.path)}+{pc - image.base:#x}' for image in ql.loader.images if image.base <= pc < image.end), f'{pc:#x}')

        result['state'] = f'error: {e or type(e).__name__} at {where}'

    result['instructions'] = count[0]
    result['exit_code'] = getattr(ql.os, 'exit_code', None)
    result['first_missing'] = collect.unimplemented or ''

    if result['state'] == 'ok' and result['exit_code']:
        result['state'] = 'failed'

    if wine and ql.loader.wine_startup.blocker:
        result['state'] = 'blocked'
        result['first_missing'] = ql.loader.wine_startup.blocker[1] or hex(ql.loader.wine_startup.blocker[0])

    return result


def measure(path: str, rootfs: str, wine: bool, timeout: int) -> dict:
    command = [sys.executable, os.path.abspath(__file__), '--child', path, '--rootfs', rootfs, '--timeout', str(timeout)]

    if wine:
        command.append('--wine')

    try:
        done = subprocess.run(command, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=timeout + 60, cwd=ROOT)
    except subprocess.TimeoutExpired:
        return {'state': 'timeout', 'instructions': 0, 'first_missing': '', 'exit_code': None}

    for line in reversed(done.stdout.splitlines()):
        if line.startswith('RESULT '):
            return json.loads(line[len('RESULT '):])

    return {'state': f'crashed ({done.returncode})', 'instructions': 0, 'first_missing': '', 'exit_code': None}


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--rootfs', required=True, help='stock Windows x86-64 rootfs, for shim mode')
    parser.add_argument('--wine-rootfs', help='rootfs with the Wine overlay (winecollector.py), for Wine mode')
    parser.add_argument('--corpus', help='directory of .exe files (default: <rootfs>/bin)')
    parser.add_argument('--wine-only', action='store_true', help='skip shim mode (for programs that are built for Wine\'s DLLs)')
    parser.add_argument('--timeout', type=int, default=120, help='seconds a run may take')
    parser.add_argument('--child', help=argparse.SUPPRESS)
    parser.add_argument('--wine', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.child:
        print('\nRESULT ' + json.dumps(run_child(args.child, args.rootfs, args.wine, args.timeout)))

        return 0

    corpus = args.corpus or os.path.join(args.rootfs, 'bin')
    programs = sorted(name for name in os.listdir(corpus) if name.casefold().endswith('.exe') and name not in DEFAULT_SKIP)

    modes = ([] if args.wine_only else [('shim', args.rootfs)]) + ([('wine', args.wine_rootfs)] if args.wine_rootfs else [])

    print('| program | mode | state | instructions | exit code | first missing |')
    print('| --- | --- | --- | ---: | ---: | --- |')

    for name in programs:
        for mode, rootfs in modes:
            # the program is looked up in the rootfs of the mode, which has the same files
            path = os.path.join(corpus, name)
            result = measure(path, rootfs, mode == 'wine', args.timeout)

            exit_code = '' if result['exit_code'] is None else f'{result["exit_code"]:#x}'
            print(f'| {name} | {mode} | {result["state"]} | {result["instructions"]} | {exit_code} | {result["first_missing"]} |', flush=True)

    return 0


if __name__ == '__main__':
    sys.exit(main())
