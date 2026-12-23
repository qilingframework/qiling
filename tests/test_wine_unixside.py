#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import struct
import sys
import time
import unittest

sys.path.append("..")

from qiling import Qiling
from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
from qiling.os.windows.const import STATUS_SUCCESS
from qiling.os.windows.ntsyscall import STATUS_NOT_IMPLEMENTED, NtSyscallArgs
from qiling.os.windows.wine_startup import (
    UNIX_CALL_DBG_WRITE,
    UNIX_CALL_LOAD_SO_DLL,
    UNIX_CALL_SYSTEM_TIME_PRECISE,
    nt_continue,
    unix_call
)

# 100ns intervals between 1601-01-01 and 1970-01-01
FILETIME_UNIX_EPOCH = 116444736000000000


class WineUnixSideTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_linux"

    DATA = 0x200000

    def setUp(self) -> None:
        self.ql = Qiling(code=b'\x90' * 8, rootfs=self.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.LINUX, verbose=QL_VERBOSE.OFF)
        self.ql.mem.map(self.DATA, 0x2000)

    def test_dbg_write_logs_the_text_and_returns_its_length(self):
        text = b'wine: hello\n'

        self.ql.mem.write(self.DATA + 0x100, text)
        # struct wine_dbg_write_params { const char *str; unsigned int len; }
        self.ql.mem.write(self.DATA, struct.pack('<QI', self.DATA + 0x100, len(text)))

        with self.assertLogs(self.ql.log, level='DEBUG') as logs:
            result = unix_call(self.ql, UNIX_CALL_DBG_WRITE, self.DATA)

        self.assertEqual(result, len(text))
        self.assertIn('wine: hello', '\n'.join(logs.output))

    def test_system_time_precise_writes_the_current_filetime(self):
        before = FILETIME_UNIX_EPOCH + int(time.time() * 10_000_000)

        result = unix_call(self.ql, UNIX_CALL_SYSTEM_TIME_PRECISE, self.DATA)

        after = FILETIME_UNIX_EPOCH + int(time.time() * 10_000_000)
        written = self.ql.mem.read_ptr(self.DATA, 8)

        self.assertEqual(result, STATUS_SUCCESS)
        self.assertTrue(before <= written <= after, f'{before} <= {written} <= {after}')

    def test_unimplemented_unix_call_is_reported_by_name(self):
        with self.assertLogs(self.ql.log, level='WARNING') as logs:
            result = unix_call(self.ql, UNIX_CALL_LOAD_SO_DLL, self.DATA)

        self.assertEqual(result, STATUS_NOT_IMPLEMENTED)
        self.assertIn('load_so_dll', '\n'.join(logs.output))

    def test_unknown_unix_call_is_reported_by_number(self):
        with self.assertLogs(self.ql.log, level='WARNING') as logs:
            result = unix_call(self.ql, 99, self.DATA)

        self.assertEqual(result, STATUS_NOT_IMPLEMENTED)
        self.assertIn('99', '\n'.join(logs.output))

    def test_a_call_to_the_unix_half_of_another_dll_is_reported_when_nothing_answers_it(self):
        self.ql.os.nt_unix_libraries = {0x178000000: 7}

        with self.assertLogs(self.ql.log, level='WARNING') as logs:
            result = unix_call(self.ql, 5, self.DATA, handle=7)

        self.assertEqual(result, STATUS_NOT_IMPLEMENTED)
        self.assertIn('unix library 7', '\n'.join(logs.output))

    def test_nt_continue_restores_the_context_including_rip_and_rsp(self):
        # x64 CONTEXT: general purpose registers start at 0x78 (rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi,
        # r8..r15, rip), eflags is at 0x44
        values = {
            'rax': 0xa0, 'rcx': 0xa1, 'rdx': 0xa2, 'rbx': 0xa3, 'rsp': 0xa4, 'rbp': 0xa5, 'rsi': 0xa6, 'rdi': 0xa7,
            'r8' : 0xa8, 'r9' : 0xa9, 'r10': 0xaa, 'r11': 0xab, 'r12': 0xac, 'r13': 0xad, 'r14': 0xae, 'r15': 0xaf,
            'rip': 0xb0
        }
        values = {name: (value << 40) | 0x1000 for name, value in values.items()}

        context = bytearray(0x4d0)
        context[0x44:0x48] = struct.pack('<I', 0x246)
        context[0x78:0x78 + 17 * 8] = struct.pack('<17Q', *values.values())
        self.ql.mem.write(self.DATA, bytes(context))

        regs = self.ql.arch.regs
        regs.r10 = self.DATA     # ContextRecord
        regs.rdx = 0             # TestAlert
        regs.rsp = self.DATA + 0x1000

        self.assertIsNone(nt_continue(self.ql, NtSyscallArgs(self.ql)))

        for name, value in values.items():
            self.assertEqual(regs.read(name), value, name)

        self.assertEqual(regs.eflags, 0x246)


if __name__ == "__main__":
    unittest.main()
