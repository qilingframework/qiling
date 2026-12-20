#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import os
import sys
import unittest

sys.path.append("..")

from qiling import Qiling
from qiling.const import QL_VERBOSE

# a copy of the x8664_windows rootfs with Wine's DLLs overlaid, see examples/scripts/winecollector.py
WINE_ROOTFS = os.environ.get('QL_WINE_ROOTFS')

WINE_PROFILE = {'WINE': {'enabled': 'true'}}


@unittest.skipUnless(WINE_ROOTFS and os.path.isdir(WINE_ROOTFS), 'set QL_WINE_ROOTFS to a rootfs with the Wine overlay')
class WineStartupTest(unittest.TestCase):
    def make_ql(self, **kwargs) -> Qiling:
        return Qiling([os.path.join(WINE_ROOTFS, 'bin', 'x8664_hello.exe')], WINE_ROOTFS, verbose=QL_VERBOSE.OFF, **kwargs)

    def test_only_ntdll_is_mapped_and_it_is_not_intercepted(self):
        ql = self.make_ql(profile=WINE_PROFILE)

        names = [os.path.basename(image.path).casefold() for image in ql.loader.images]
        self.assertEqual(names, ['x8664_hello.exe', 'ntdll.dll'])

        ntdll = ql.loader.images[1]
        self.assertFalse(any(ntdll.base <= ea < ntdll.end for ea in ql.loader.import_symbols))

    def test_ntdll_slots_published_by_the_unix_side_are_set(self):
        ql = self.make_ql(profile=WINE_PROFILE)
        ntdll = ql.loader.import_address_table['ntdll.dll']

        for name in (b'__wine_syscall_dispatcher', b'__wine_unix_call_dispatcher', b'__wine_unixlib_handle'):
            self.assertNotEqual(ql.mem.read_ptr(ntdll[name], 8), 0, name)

    def test_process_init_gets_through_heap_creation_and_its_parameters(self):
        ql = self.make_ql(profile=WINE_PROFILE)
        startup = ql.loader.wine_startup
        original_params = ql.loader.PEB.ProcessParameters

        ql.run(timeout=90_000_000)

        names = [name for _, name in startup.trace]

        # the process heap is reserved and committed, ntdll copies the parameters we built into a block
        # of its own, releases ours, opens the working directory and asks about its volume
        self.assertEqual(names, ['NtAllocateVirtualMemory'] * 3 + ['NtFreeVirtualMemory', 'NtOpenFile', 'NtQueryVolumeInformationFile'])
        self.assertEqual(startup.blocker[1], 'NtQueryVolumeInformationFile')
        self.assertNotEqual(ql.loader.PEB.ProcessParameters, original_params)

    def test_default_mode_is_unchanged(self):
        # the stock rootfs: the default mode must keep loading the shim dlls
        rootfs = '../examples/rootfs/x8664_windows'
        ql = Qiling([os.path.join(rootfs, 'bin', 'x8664_hello.exe')], rootfs, verbose=QL_VERBOSE.OFF)

        names = {os.path.basename(image.path).casefold() for image in ql.loader.images}
        self.assertIn('kernel32.dll', names)

        ntdll = next(image for image in ql.loader.images if os.path.basename(image.path).casefold() == 'ntdll.dll')
        self.assertTrue(any(ntdll.base <= ea < ntdll.end for ea in ql.loader.import_symbols))


if __name__ == "__main__":
    unittest.main()
