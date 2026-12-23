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
from qiling.os.windows.const import STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS
from qiling.os.windows.handle import Handle, HandleManager
from qiling.os.windows.ntconsole import register as register_console
from qiling.os.windows.ntfile import NtDevice
from qiling.os.windows.ntnsi import IOCTL_NSIPROXY_WINE_ICMP_ECHO, IP_BUF_TOO_SMALL, IP_REQ_TIMED_OUT, IP_SUCCESS, REPLY_FORMAT, REPLY_SIZE, register
from qiling.os.windows.ntsync import NtEvent
from qiling.os.windows.ntsyscall import NtSyscallDispatcher, NtSyscallTable, PythonBackend

NTDEVICEIOCONTROLFILE = 0x3d


def echo_request(destination: bytes, payload: bytes = b'abcdefgh', reply_ptr: int = 0x1000, ttl: int = 0, timeout: int = 1000, family: int = 2, bits: int = 64) -> bytes:
    """struct nsiproxy_icmp_echo of a 64 bit caller"""

    source = struct.pack('<H2x4s20x', family, b'\x00' * 4)
    dest = struct.pack('<H2x4s20x', family, destination)

    return source + dest + struct.pack('<QBBBBIII', reply_ptr, bits, ttl, 0, 0, 0, len(payload), timeout) + payload


class NtNsiTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"

    DATA = 0x140000800     # inside the shellcode memory
    STACK = 0x140000400

    IOSB = DATA
    IN = DATA + 0x40
    OUT = DATA + 0x200

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling(code=b'\x90' * 8, rootfs=cls.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)

    def setUp(self) -> None:
        self.ql.os.handle_manager = HandleManager()
        self.manager = self.ql.os.handle_manager

        backend = PythonBackend()
        register_console(backend)
        register(backend)
        self.dispatcher = NtSyscallDispatcher(NtSyscallTable({NTDEVICEIOCONTROLFILE: 'NtDeviceIoControlFile'}), backend)

        self.device = self.add(NtDevice('nsi'))
        self.ql.mem.write(self.DATA, b'\xcc' * 0x400)

    def add(self, obj) -> int:
        handle = Handle(obj=obj)
        self.manager.append(handle)

        return handle.id

    def ioctl(self, request: bytes, out_length: int = 0x100, code: int = IOCTL_NSIPROXY_WINE_ICMP_ECHO, event: int = 0, apc: int = 0, handle: int = 0) -> int:
        self.ql.mem.write(self.IN, request)

        regs = self.ql.arch.regs
        regs.eax = NTDEVICEIOCONTROLFILE

        for reg, value in zip(('r10', 'rdx', 'r8', 'r9'), (handle or self.device, event, apc, 0)):
            regs.write(reg, value)

        regs.rsp = self.STACK

        for i, value in enumerate((self.IOSB, code, self.IN, len(request), self.OUT, out_length)):
            self.ql.mem.write_ptr(self.STACK + 0x28 + i * 8, value)

        self.dispatcher(self.ql)

        return regs.eax

    def reply(self) -> tuple:
        return struct.unpack(REPLY_FORMAT, bytes(self.ql.mem.read(self.OUT, REPLY_SIZE)))

    def test_a_loopback_address_answers_at_once_with_the_data_of_the_request(self):
        self.assertEqual(self.ioctl(echo_request(b'\x7f\x00\x00\x01', b'0123456789'), 0x100), STATUS_SUCCESS)

        address, status, round_trip, data_size, packets, data_ptr, ttl, tos, flags, option_size, option_ptr = self.reply()

        self.assertEqual((address, status, round_trip, packets, data_size), (0x0100007f, IP_SUCCESS, 0, 1, 10))
        self.assertEqual(ttl, 128)

        # the data follows the structure, wherever the caller's buffer is (0x1000 in this request), and is what was sent
        self.assertEqual((data_ptr, option_ptr), (0x1000 + REPLY_SIZE, 0x1000 + REPLY_SIZE))
        self.assertEqual(bytes(self.ql.mem.read(self.OUT + REPLY_SIZE, 10)), b'0123456789')

        # the number of bytes of the answer is told
        self.assertEqual(self.ql.mem.read_ptr(self.IOSB + 8, 8), REPLY_SIZE + 10)

    def test_the_whole_of_127_0_0_0_8_answers_and_nothing_else_does(self):
        self.ioctl(echo_request(b'\x7f\x10\x20\x30'))
        self.assertEqual(self.reply()[1], IP_SUCCESS)

        self.ioctl(echo_request(b'\x08\x08\x08\x08'))
        self.assertEqual(self.reply()[1:5], (IP_REQ_TIMED_OUT, 0, 0, 0))

    def test_waiting_for_nobody_spends_the_timeout_on_the_clock_of_the_emulator(self):
        manager = self.ql.os.thread_manager
        before = manager.now()

        self.ioctl(echo_request(b'\x0a\x01\x02\x03', timeout=5000))

        self.assertGreaterEqual(manager.now() - before, 5_000_000_000)

    def test_a_reply_buffer_that_is_too_small_says_so(self):
        # the structure, the 8 bytes of an ICMP error and the data have to fit
        self.assertEqual(self.ioctl(echo_request(b'\x7f\x00\x00\x01', b'x' * 32), out_length=REPLY_SIZE + 8 + 31), STATUS_SUCCESS)
        self.assertEqual(self.reply()[1], IP_BUF_TOO_SMALL)

        self.assertEqual(self.ioctl(echo_request(b'\x7f\x00\x00\x01', b'x' * 32), out_length=REPLY_SIZE + 8 + 32), STATUS_SUCCESS)
        self.assertEqual(self.reply()[1], IP_SUCCESS)

    def test_the_event_that_was_given_is_signaled_once_the_answer_is_there(self):
        event = NtEvent(1, False)

        self.assertEqual(self.ioctl(echo_request(b'\x7f\x00\x00\x01'), event=self.add(event)), STATUS_SUCCESS)
        self.assertTrue(event.state)

    def test_requests_that_are_not_supported_or_not_valid(self):
        self.assertEqual(self.ioctl(echo_request(b'\x7f\x00\x00\x01'), apc=0x401000), STATUS_NOT_IMPLEMENTED)
        self.assertEqual(self.ioctl(b'\x00' * 8), STATUS_INVALID_PARAMETER)
        self.assertEqual(self.ioctl(echo_request(b'\x7f\x00\x00\x01', family=23)), STATUS_INVALID_PARAMETER)
        self.assertEqual(self.ioctl(echo_request(b'\x7f\x00\x00\x01', bits=32)), STATUS_INVALID_PARAMETER)

        with self.assertLogs(self.ql.log, level='WARNING'):
            self.assertEqual(self.ioctl(echo_request(b'\x7f\x00\x00\x01'), code=0x120000 | 0x404 << 2), STATUS_NOT_IMPLEMENTED)


if __name__ == "__main__":
    unittest.main()
