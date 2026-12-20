#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import os
import struct
import sys
import unittest

sys.path.append("..")

from qiling import Qiling
from qiling.const import QL_VERBOSE
from qiling.os.windows.wine_startup import WineStartup

# a copy of the x8664_windows rootfs with Wine's DLLs and nls files overlaid, see examples/scripts/winecollector.py (--nls-dir)
WINE_ROOTFS = os.environ.get('QL_WINE_ROOTFS')

WINE_PROFILE = {'WINE': {'enabled': 'true'}}


class WineTebTest(unittest.TestCase):
    """What Wine's unix side puts in the TEB: this needs no Wine dlls"""

    ROOTFS = '../examples/rootfs/x8664_windows'

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling([os.path.join(cls.ROOTFS, 'bin', 'x8664_hello.exe')], cls.ROOTFS, verbose=QL_VERBOSE.OFF)

        WineStartup(cls.ql, cls.ql.loader).init_teb()

        cls.teb = cls.ql.loader.TEB.TebAddress

    def read(self, offset: int, size: int = 8) -> int:
        return self.ql.mem.read_ptr(self.teb + offset, size)

    def test_the_activation_context_stack_is_set_up(self):
        # ActivationContextStackPointer points at the stack that is part of the TEB, and its frame cache is an empty list
        self.assertEqual(self.read(0x2c8), self.teb + 0x290)

        frame_cache = self.teb + 0x290 + 8

        self.assertEqual((self.read(0x290), self.read(0x298), self.read(0x2a0)), (0, frame_cache, frame_cache))

    def test_the_static_unicode_string_uses_the_static_buffer(self):
        length, maximum, _, buffer = struct.unpack('<HHIQ', bytes(self.ql.mem.read(self.teb + 0x1258, 16)))

        self.assertEqual((length, maximum, buffer), (0, 261 * 2, self.teb + 0x1268))

    def test_the_client_id_names_the_process_and_thread(self):
        self.assertEqual(self.read(0x40), self.ql.os.profile.getint('KERNEL', 'pid'))
        self.assertEqual(self.read(0x48), self.ql.os.thread_manager.cur_thread.id)
        self.assertEqual((self.read(0x7d8), self.read(0x7e0)), (self.read(0x40), self.read(0x48)))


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

    def test_ntdll_maps_kernel32_and_its_imports_sets_up_the_locale_and_wants_threads(self):
        ql = self.make_ql(profile=WINE_PROFILE)
        startup = ql.loader.wine_startup
        original_params = ql.loader.PEB.ProcessParameters

        ql.run(timeout=90_000_000)

        names = [name for _, name in startup.trace]

        # the process heap, the parameters (ntdll copies the ones we built and frees ours), the working directory and
        # its volume, the user and the registry settings of ntdll, the image information of the process
        self.assertEqual(names[:19], [
            'NtAllocateVirtualMemory', 'NtAllocateVirtualMemory', 'NtAllocateVirtualMemory', 'NtFreeVirtualMemory',
            'NtOpenFile', 'NtQueryVolumeInformationFile',
            'NtOpenKey', 'NtQuerySystemInformation', 'NtQueryInformationToken', 'NtCreateKey', 'NtOpenKey', 'NtClose',
            'NtOpenKey', 'NtOpenKey', 'NtQueryValueKey', 'NtClose',
            'NtQueryInformationProcess', 'NtSetInformationProcess', 'NtQueryVirtualMemory'
        ])
        self.assertNotEqual(ql.loader.PEB.ProcessParameters, original_params)

        # then it loads kernel32 and, as that imports it, kernelbase: it finds the file, identifies it, makes a section
        # of it, checks what it is, and maps it
        load = ['NtOpenFile', 'NtOpenFile', 'NtFsControlFile', 'NtCreateSection', 'NtQuerySection', 'NtClose', 'NtMapViewOfSection']
        self.assertEqual(names[19:26], load)
        self.assertEqual(names[26:33], load)

        loaded = {os.path.basename(image.path).casefold() for image in ql.loader.images}
        self.assertTrue({'kernel32.dll', 'kernelbase.dll'} <= loaded, loaded)

        # it looks for the manifest of the executable, sets up the locale from the nls tables of the overlay, and then wants
        # to know about the threads of the process
        self.assertEqual(names[-5:], ['NtOpenFile', 'NtInitializeNlsFiles', 'NtQueryDefaultLocale', 'NtGetNlsSectionPtr', 'NtGetNextThread'])
        self.assertEqual(startup.blocker[1], 'NtGetNextThread')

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
