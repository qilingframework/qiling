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
from qiling.os.windows.wsunix import (
    ERROR_INSUFFICIENT_BUFFER,
    HOSTENT_FORMAT,
    HOSTENT_SIZE,
    WS_UNIX_GETHOSTBYNAME,
    WS_UNIX_GETHOSTNAME,
    WSAEFAULT,
    WSAHOST_NOT_FOUND,
    WS2_32
)


class WsUnixTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"

    DATA = 0x140000800     # inside the shellcode memory

    PARAMS = DATA
    NAME = DATA + 0x40
    HOST = DATA + 0x100
    SIZE = DATA + 0x80

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling(code=b'\x90' * 8, rootfs=cls.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)

    def lookup(self, name: str, room: int = 0x200) -> int:
        self.ql.mem.write(self.NAME, name.encode() + b'\x00')
        self.ql.mem.write_ptr(self.SIZE, room, 4)
        self.ql.mem.write(self.PARAMS, struct.pack('<QQQ', self.NAME, self.HOST, self.SIZE))

        return WS2_32[WS_UNIX_GETHOSTBYNAME](self.ql, self.PARAMS)

    def host(self) -> tuple:
        """(name, address type, length, [addresses]) of the hostent that was made"""

        name_ptr, aliases, family, length, addresses = struct.unpack(HOSTENT_FORMAT, bytes(self.ql.mem.read(self.HOST, HOSTENT_SIZE)))

        self.assertEqual(self.ql.mem.read_ptr(aliases, 8), 0)

        found = []
        while self.ql.mem.read_ptr(addresses + 8 * len(found), 8):
            found.append(bytes(self.ql.mem.read(self.ql.mem.read_ptr(addresses + 8 * len(found), 8), length)))

        return self.ql.mem.string(name_ptr), family, length, found

    def test_the_host_name_is_the_name_of_the_computer_of_the_profile(self):
        self.ql.mem.write(self.PARAMS, struct.pack('<QI4x', self.NAME, 64))

        self.assertEqual(WS2_32[WS_UNIX_GETHOSTNAME](self.ql, self.PARAMS), 0)
        self.assertEqual(self.ql.mem.string(self.NAME), self.ql.os.profile.get('SYSTEM', 'computername'))

        # it has to fit, with its terminator
        self.ql.mem.write(self.PARAMS, struct.pack('<QI4x', self.NAME, 3))
        self.assertEqual(WS2_32[WS_UNIX_GETHOSTNAME](self.ql, self.PARAMS), WSAEFAULT)

    def test_a_numeric_address_is_its_own_host(self):
        self.assertEqual(self.lookup('192.168.1.7'), 0)
        self.assertEqual(self.host(), ('192.168.1.7', 2, 4, [bytes([192, 168, 1, 7])]))

    def test_localhost_and_the_name_of_the_computer_are_the_loopback_address(self):
        for name in ('localhost', 'LOCALHOST', self.ql.os.profile.get('SYSTEM', 'computername')):
            self.assertEqual(self.lookup(name), 0, name)
            self.assertEqual(self.host()[3], [b'\x7f\x00\x00\x01'], name)

    def test_other_names_are_not_found(self):
        self.assertEqual(self.lookup('nosuch.example'), WSAHOST_NOT_FOUND)

    def test_a_buffer_that_is_too_small_is_told_how_big_it_has_to_be(self):
        self.assertEqual(self.lookup('localhost', room=16), ERROR_INSUFFICIENT_BUFFER)

        needed = self.ql.mem.read_ptr(self.SIZE, 4)
        self.assertGreater(needed, 16)

        self.assertEqual(self.lookup('localhost', room=needed), 0)


if __name__ == "__main__":
    unittest.main()
