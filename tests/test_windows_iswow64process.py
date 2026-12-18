#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import sys
import unittest

sys.path.append("..")
from qiling import Qiling
from qiling.const import QL_VERBOSE
from qiling.os.windows.const import ERROR_INVALID_HANDLE
from qiling.os.windows.dlls.kernel32.wow64apiset import hook_IsWow64Process

ARCHES = (
    ("x86_windows", "x86_hello.exe", 32),
    ("x8664_windows", "x8664_hello.exe", 64),
)


class IsWow64ProcessTest(unittest.TestCase):
    def call(self, ql: Qiling, hprocess: int, buf: int) -> int:
        # invoke the hook body directly, bypassing the guest calling convention
        return hook_IsWow64Process.__wrapped__(ql, 0, {"hProcess": hprocess, "Wow64Process": buf})

    def test_is_wow64_process(self):
        for arch, binary, bits in ARCHES:
            with self.subTest(arch=arch):
                rootfs = f"../examples/rootfs/{arch}"
                ql = Qiling([f"{rootfs}/bin/{binary}"], rootfs, verbose=QL_VERBOSE.OFF)
                ql.run()

                buf = ql.os.heap.alloc(8)
                mask = (1 << bits) - 1
                pid = ql.os.profile.getint("KERNEL", "pid")

                # pseudo handle and GetCurrentProcess value both identify the current process
                for handle in (mask, pid):
                    ql.mem.write(buf, b"\xff" * 8)
                    self.assertEqual(self.call(ql, handle, buf), 1)
                    # a full BOOL is written, and the neighbouring bytes are untouched
                    self.assertEqual(ql.mem.read(buf, 8), b"\x00" * 4 + b"\xff" * 4)

                # any other process is unknown
                ql.mem.write(buf, b"\xff" * 4)
                self.assertEqual(self.call(ql, 0x1234, buf), 0)
                self.assertEqual(ql.os.last_error, ERROR_INVALID_HANDLE)
                self.assertEqual(ql.mem.read(buf, 4), b"\xff" * 4)


if __name__ == "__main__":
    unittest.main()
