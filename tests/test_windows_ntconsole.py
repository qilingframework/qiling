#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import struct
import sys
import unittest

sys.path.append("..")

from qiling import Qiling
from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
from qiling.extensions.pipe import SimpleOutStream
from qiling.os.windows.const import STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_HANDLE, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS
from qiling.os.windows.handle import Handle, HandleManager
from qiling.os.windows.ntconsole import (
    IOCTL_CONDRV_GET_MODE,
    IOCTL_CONDRV_GET_OUTPUT_INFO,
    IOCTL_CONDRV_SET_MODE,
    IOCTL_CONDRV_WRITE_CONSOLE,
    IOCTL_CONDRV_WRITE_FILE,
    FILE_DEVICE_CONSOLE,
    OUTPUT_INFO,
    register
)
from qiling.os.windows.ntfile import NtStandardStream
from qiling.os.windows.ntsyscall import NtSyscallDispatcher, NtSyscallTable, PythonBackend

NTDEVICEIOCONTROLFILE = 0x3d

# the codes of Wine's condrv: CTL_CODE(FILE_DEVICE_CONSOLE, function, METHOD_BUFFERED, access)
def ctl_code(function: int, access: int) -> int:
    return (FILE_DEVICE_CONSOLE << 16) | (access << 14) | (function << 2)

FILE_ANY_ACCESS, FILE_READ_ACCESS, FILE_WRITE_ACCESS = 0, 1, 2


class NtConsoleTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"

    DATA = 0x140000800     # inside the shellcode memory
    STACK = 0x140000400

    IOSB = DATA
    IN = DATA + 0x40
    OUT = DATA + 0x100

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling(code=b'\x90' * 8, rootfs=cls.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)

    def setUp(self) -> None:
        self.ql.os.handle_manager = HandleManager()
        self.manager = self.ql.os.handle_manager

        self.stdout = SimpleOutStream(1)
        self.ql.os.stdout = self.stdout

        backend = PythonBackend()
        register(backend)
        self.dispatcher = NtSyscallDispatcher(NtSyscallTable({NTDEVICEIOCONTROLFILE: 'NtDeviceIoControlFile'}), backend)

        self.console = self.add(NtStandardStream(self.ql, 'stdout', False))
        self.keyboard = self.add(NtStandardStream(self.ql, 'stdin', True))

        self.ql.mem.write(self.DATA, b'\xcc' * 0x400)

    def add(self, obj) -> int:
        handle = Handle(obj=obj)
        self.manager.append(handle)

        return handle.id

    def ioctl(self, handle: int, code: int, data: bytes = b'', out_length: int = 0) -> int:
        self.ql.mem.write(self.IN, data)

        regs = self.ql.arch.regs
        regs.eax = NTDEVICEIOCONTROLFILE

        for reg, value in zip(('r10', 'rdx', 'r8', 'r9'), (handle, 0, 0, 0)):
            regs.write(reg, value)

        regs.rsp = self.STACK

        for i, value in enumerate((self.IOSB, code, self.IN, len(data), self.OUT, out_length)):
            self.ql.mem.write_ptr(self.STACK + 0x28 + i * 8, value)

        self.dispatcher(self.ql)

        return regs.eax

    def information(self) -> int:
        return self.ql.mem.read_ptr(self.IOSB + 8, 8)

    def test_the_codes_are_those_of_wines_console_driver(self):
        # WriteConsoleW, as the first ioctl of hostname.exe asks for it
        self.assertEqual(ctl_code(IOCTL_CONDRV_WRITE_CONSOLE, FILE_WRITE_ACCESS), 0x508078)
        self.assertEqual(ctl_code(IOCTL_CONDRV_GET_MODE, FILE_READ_ACCESS), 0x504000)

    def test_text_written_to_the_console_goes_to_the_standard_stream_as_utf8(self):
        text = 'olá, mundo\r\n'

        self.assertEqual(self.ioctl(self.console, ctl_code(IOCTL_CONDRV_WRITE_CONSOLE, FILE_WRITE_ACCESS), text.encode('utf-16le')), STATUS_SUCCESS)
        self.assertEqual(self.stdout.read(), text.encode('utf-8'))

    def test_bytes_written_to_the_console_are_written_as_they_are(self):
        self.assertEqual(self.ioctl(self.console, ctl_code(IOCTL_CONDRV_WRITE_FILE, FILE_WRITE_ACCESS), b'ansi text'), STATUS_SUCCESS)
        self.assertEqual(self.stdout.read(), b'ansi text')

    def test_the_mode_depends_on_the_side_of_the_console(self):
        code = ctl_code(IOCTL_CONDRV_GET_MODE, FILE_READ_ACCESS)

        self.assertEqual(self.ioctl(self.console, code, out_length=4), STATUS_SUCCESS)
        self.assertEqual((self.ql.mem.read_ptr(self.OUT, 4), self.information()), (0x3, 4))

        self.assertEqual(self.ioctl(self.keyboard, code, out_length=4), STATUS_SUCCESS)
        self.assertEqual(self.ql.mem.read_ptr(self.OUT, 4), 0x7)

        self.assertEqual(self.ioctl(self.console, ctl_code(IOCTL_CONDRV_SET_MODE, FILE_WRITE_ACCESS), struct.pack('<I', 1)), STATUS_SUCCESS)
        self.assertEqual(self.ioctl(self.console, code, out_length=2), STATUS_BUFFER_TOO_SMALL)

    def test_the_screen_buffer_is_an_empty_80_by_25_console(self):
        self.assertEqual(self.ioctl(self.console, ctl_code(IOCTL_CONDRV_GET_OUTPUT_INFO, FILE_READ_ACCESS), out_length=len(OUTPUT_INFO)), STATUS_SUCCESS)

        info = struct.unpack('<18h16I', bytes(self.ql.mem.read(self.OUT, len(OUTPUT_INFO))))

        self.assertEqual(info[4:6], (80, 25))      # width and height of the buffer
        self.assertEqual(info[8:12], (0, 0, 79, 24))   # the window is all of it
        self.assertEqual(info[2:4], (0, 0))        # the cursor is at the top left

    def test_other_requests_are_reported_as_not_implemented_and_other_handles_are_not_consoles(self):
        self.assertEqual(self.ioctl(self.console, ctl_code(22, FILE_ANY_ACCESS)), STATUS_NOT_IMPLEMENTED)

        self.assertEqual(self.ioctl(self.add(object()), ctl_code(IOCTL_CONDRV_GET_MODE, FILE_READ_ACCESS), out_length=4), STATUS_NOT_IMPLEMENTED)
        self.assertEqual(self.ioctl(0x1234, ctl_code(IOCTL_CONDRV_GET_MODE, FILE_READ_ACCESS), out_length=4), STATUS_INVALID_HANDLE)

        # a device that is not the console is not asked about its console functions
        self.assertEqual(self.ioctl(self.console, 0x12 << 16 | IOCTL_CONDRV_GET_MODE << 2, out_length=4), STATUS_NOT_IMPLEMENTED)


if __name__ == "__main__":
    unittest.main()
