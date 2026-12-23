#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import sys
import unittest

sys.path.append("..")

from qiling import Qiling
from qiling.const import QL_VERBOSE
from qiling.os.windows.structs import KUSER_SHARED_DATA


class KUserSharedDataTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"

    def test_the_shared_data_of_a_loaded_program_is_where_windows_10_has_it(self):
        ql = Qiling([f'{self.ROOTFS}/bin/x8664_hello.exe'], self.ROOTFS, verbose=QL_VERBOSE.OFF)
        data = ql.os.profile.getint('OS64', 'KI_USER_SHARED_DATA')
        sysconf = ql.os.profile['SYSTEM']

        # the system root is 16 bit text, whatever the host's wide characters are
        self.assertEqual(bytes(ql.mem.read(data + 0x30, 2 * len(ql.os.windir))).decode('utf-16le'), ql.os.windir)
        self.assertEqual(ql.mem.read_ptr(data + 0x30 + 2 * len(ql.os.windir), 2), 0)

        self.assertEqual(ql.mem.read_ptr(data + 0x264, 4), sysconf.getint('productType'))
        self.assertEqual(ql.mem.read_ptr(data + 0x26c, 4), sysconf.getint('majorVersion'))
        self.assertEqual(ql.mem.read_ptr(data + 0x270, 4), sysconf.getint('minorVersion'))
        self.assertEqual(ql.mem.read_ptr(data + 0x2d4, 1), 0)

        # and the object that the shims read the version from sees the same
        self.assertEqual(ql.os.KUSER_SHARED_DATA.NtMajorVersion, sysconf.getint('majorVersion'))

    def test_the_layout_is_a_page_with_the_clocks_and_the_features_at_their_offsets(self):
        self.assertEqual(KUSER_SHARED_DATA.sizeof(), 0x1000)
        self.assertEqual([KUSER_SHARED_DATA.InterruptTime.offset, KUSER_SHARED_DATA.SystemTime.offset, KUSER_SHARED_DATA.TickCount.offset], [0x8, 0x14, 0x320])
        self.assertEqual([KUSER_SHARED_DATA.ProcessorFeatures.offset, KUSER_SHARED_DATA.NumberOfPhysicalPages.offset], [0x274, 0x2e8])


if __name__ == "__main__":
    unittest.main()
