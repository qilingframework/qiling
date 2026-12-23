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
from qiling.os.windows.const import ERROR_CLIPBOARD_NOT_OPEN, STATUS_SUCCESS, STATUS_UNSUCCESSFUL
from qiling.os.windows.ntsyscall import NtSyscallDispatcher, NtSyscallTable, PythonBackend
from qiling.os.windows.ntthread import TEB_LAST_ERROR
from qiling.os.windows.ntuser import STATUS_WIN32, register
from qiling.os.windows.thread import QlWindowsThread

NAMES = (
    'NtUserInitializeClientPfnArrays', 'NtUserOpenClipboard', 'NtUserCloseClipboard', 'NtUserEmptyClipboard', 'NtUserCountClipboardFormats',
    'NtUserIsClipboardFormatAvailable', 'NtUserSetClipboardData', 'NtUserGetClipboardData', 'NtUserGetSystemDpiForProcess'
)
TABLE = {number: name for number, name in enumerate(NAMES, start=0x1100)}
NUMBER = {name: number for number, name in TABLE.items()}

CF_TEXT = 1


class NtUserClipboardTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"
    IMAGE = os.path.join(ROOTFS, 'bin', 'x8664_hello.exe')

    STACK_AT = 0x7ffffffde800     # inside the stack the loader sets up
    SCRATCH = 0x7ffffffdf000

    PARAMS = SCRATCH + 0x100
    DATA = SCRATCH + 0x200

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling([cls.IMAGE], cls.ROOTFS, verbose=QL_VERBOSE.OFF)

    def setUp(self) -> None:
        ql = self.ql

        # the clipboard of a new process, and its one thread
        ql.os.nt_clipboard = None
        self.thread = ql.os.thread_manager.cur_thread
        ql.os.thread_manager.cur_thread = self.thread

        backend = PythonBackend()
        register(backend)
        self.dispatcher = NtSyscallDispatcher(NtSyscallTable(TABLE), backend)

        ql.mem.write(self.SCRATCH, b'\x00' * 0x400)
        ql.mem.write_ptr(self.ql.loader.TEB.TebAddress + TEB_LAST_ERROR, 0, 4)

    def syscall(self, name: str, *args: int) -> int:
        regs = self.ql.arch.regs
        regs.eax = NUMBER[name]

        for reg, value in zip(('r10', 'rdx', 'r8', 'r9'), args):
            regs.write(reg, value)

        regs.rsp = self.STACK_AT

        self.dispatcher(self.ql)

        return regs.rax

    def last_error(self) -> int:
        return self.ql.mem.read_ptr(self.ql.loader.TEB.TebAddress + TEB_LAST_ERROR, 4)

    def set(self, format: int, handle: int, data: bytes, cache_only: int = 0, seqno: int = 0) -> int:
        self.ql.mem.write(self.DATA, data)
        self.ql.mem.write(self.PARAMS, struct.pack('<QQII', self.DATA if data else 0, len(data), cache_only, seqno))

        return self.syscall('NtUserSetClipboardData', format, handle, self.PARAMS)

    def get(self, format: int) -> int:
        self.ql.mem.write(self.PARAMS, struct.pack('<QQQII', self.DATA, 1024, 1024, 0, 0))

        return self.syscall('NtUserGetClipboardData', format, self.PARAMS)

    def test_the_client_procedures_are_accepted(self):
        self.assertEqual(self.syscall('NtUserInitializeClientPfnArrays', 0, 0, 0, 0) & 0xffffffff, STATUS_SUCCESS)

    def test_a_clipboard_that_is_not_open_cannot_be_closed_emptied_set_or_read(self):
        self.assertEqual(self.syscall('NtUserCloseClipboard'), 0)
        self.assertEqual(self.last_error(), ERROR_CLIPBOARD_NOT_OPEN)

        self.assertEqual(self.syscall('NtUserEmptyClipboard'), 0)

        self.assertEqual(self.set(CF_TEXT, 0x1000, b'text\x00') & 0xffffffff, STATUS_WIN32 | ERROR_CLIPBOARD_NOT_OPEN)

        self.ql.mem.write_ptr(self.ql.loader.TEB.TebAddress + TEB_LAST_ERROR, 0, 4)
        self.assertEqual(self.get(CF_TEXT), 0)
        self.assertEqual(self.last_error(), ERROR_CLIPBOARD_NOT_OPEN)

    def test_what_is_set_is_available_and_comes_back_as_the_same_handle(self):
        self.assertEqual(self.syscall('NtUserOpenClipboard', 0, 0), 1)

        self.assertEqual(self.syscall('NtUserIsClipboardFormatAvailable', CF_TEXT), 0)
        self.assertEqual(self.get(CF_TEXT), 0)

        # a handle is a pointer, which does not fit the 32 bits of a status
        handle = 0x7ff6_1234_5670
        self.assertEqual(self.set(CF_TEXT, handle, b'EXAMPLE\x00') & 0xffffffff, STATUS_SUCCESS)

        self.assertEqual(self.syscall('NtUserIsClipboardFormatAvailable', CF_TEXT), 1)
        self.assertEqual(self.syscall('NtUserCountClipboardFormats'), 1)
        self.assertEqual(self.get(CF_TEXT), handle)

        # the size of what is there is told, for the program to know how much it would have to read
        self.assertEqual(self.ql.mem.read_ptr(self.PARAMS + 8, 8), 8)

        self.assertEqual(self.syscall('NtUserCloseClipboard'), 1)

        # it is still there once closed
        self.assertEqual(self.syscall('NtUserIsClipboardFormatAvailable', CF_TEXT), 1)

    def test_emptying_removes_the_formats(self):
        self.syscall('NtUserOpenClipboard', 0, 0)
        self.set(CF_TEXT, 0x1000, b'a\x00')

        self.assertEqual(self.syscall('NtUserEmptyClipboard'), 1)
        self.assertEqual(self.syscall('NtUserCountClipboardFormats'), 0)

    def test_a_handle_made_from_the_data_is_cached_if_the_data_has_not_changed(self):
        self.syscall('NtUserOpenClipboard', 0, 0)
        self.set(CF_TEXT, 0, b'bytes\x00')

        # the sequence number that the clipboard gave to the data is the only one that may be cached
        seqno = self.ql.os.nt_clipboard.formats[CF_TEXT][2]

        self.assertEqual(self.set(CF_TEXT, 0x2000, b'', cache_only=1, seqno=seqno + 1) & 0xffffffff, STATUS_UNSUCCESSFUL)
        self.assertEqual(self.set(CF_TEXT, 0x2000, b'', cache_only=1, seqno=seqno) & 0xffffffff, STATUS_SUCCESS)
        self.assertEqual(self.get(CF_TEXT), 0x2000)

    def test_a_clipboard_that_another_thread_has_open_cannot_be_opened(self):
        self.syscall('NtUserOpenClipboard', 0, 0)

        other = QlWindowsThread(self.ql)
        self.ql.os.thread_manager.cur_thread = other

        self.assertEqual(self.syscall('NtUserOpenClipboard', 0, 0), 0)
        self.assertEqual(self.last_error(), 5)

        # nor can it be closed or written by a thread that does not have it
        self.assertEqual(self.syscall('NtUserCloseClipboard'), 0)

        self.ql.os.thread_manager.cur_thread = self.thread

        self.assertEqual(self.syscall('NtUserCloseClipboard'), 1)

    def test_the_dpi_of_the_system_is_the_usual_one(self):
        self.assertEqual(self.syscall('NtUserGetSystemDpiForProcess', 0xffffffffffffffff), 96)


if __name__ == "__main__":
    unittest.main()
