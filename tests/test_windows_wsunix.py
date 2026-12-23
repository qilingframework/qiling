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
from qiling.os.windows.machine import Adapter, Machine
from qiling.os.windows.wsunix import (
    ERROR_INSUFFICIENT_BUFFER,
    HOSTENT_FORMAT,
    HOSTENT_SIZE,
    DNS_ERROR_NO_DNS_SERVERS,
    DNS_UNIX_GET_SEARCHLIST,
    DNS_UNIX_GET_SERVERLIST,
    DNSAPI,
    ERROR_MORE_DATA,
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

    def serverlist(self, room: int, family: int = 0, with_buffer: bool = True) -> int:
        self.ql.mem.write_ptr(self.SIZE, room, 4)
        self.ql.mem.write(self.PARAMS, struct.pack('<H6xQQ', family, self.HOST if with_buffer else 0, self.SIZE))

        return DNSAPI[DNS_UNIX_GET_SERVERLIST](self.ql, self.PARAMS)

    def test_the_dns_servers_are_those_of_the_adapters_once_each(self):
        machine = Machine()
        machine.adapters = [Adapter(name='A', dns=('192.168.1.1', '8.8.8.8')), Adapter(name='B', dns=('8.8.8.8',))]
        self.ql.os.machine = machine
        self.addCleanup(delattr, self.ql.os, 'machine')

        self.assertEqual(self.serverlist(0, with_buffer=False), 0)
        self.assertEqual(self.ql.mem.read_ptr(self.SIZE, 4), 32 + 64 * 2)

        self.assertEqual(self.serverlist(32 + 64), ERROR_MORE_DATA)
        self.assertEqual(self.serverlist(32 + 64 * 2), 0)

        count, used = struct.unpack('<II', bytes(self.ql.mem.read(self.HOST, 8)))
        self.assertEqual((count, used), (2, 2))

        for i, server in enumerate(('192.168.1.1', '8.8.8.8')):
            at = self.HOST + 32 + 64 * i
            self.assertEqual(self.ql.mem.read_ptr(at, 2), 2)
            self.assertEqual(bytes(self.ql.mem.read(at + 4, 4)), bytes(int(part) for part in server.split('.')))
            self.assertEqual(self.ql.mem.read_ptr(at + 32, 4), 16)

    def test_there_are_no_dns_servers_without_adapters_and_no_ipv6_ones(self):
        machine = Machine()
        machine.adapters = []
        self.ql.os.machine = machine
        self.addCleanup(delattr, self.ql.os, 'machine')

        self.assertEqual(self.serverlist(0x200), DNS_ERROR_NO_DNS_SERVERS)

        machine.adapters = [Adapter()]
        self.assertEqual(self.serverlist(0x200, family=23), DNS_ERROR_NO_DNS_SERVERS)

    def test_the_search_list_is_empty(self):
        self.ql.mem.write_ptr(self.SIZE, 0x100, 4)
        self.ql.mem.write(self.PARAMS, struct.pack('<QQ', self.HOST, self.SIZE))

        self.assertEqual(DNSAPI[DNS_UNIX_GET_SEARCHLIST](self.ql, self.PARAMS), 0)
        self.assertEqual(self.ql.mem.read_ptr(self.SIZE, 4), 2)
        self.assertEqual(self.ql.mem.read_ptr(self.HOST, 2), 0)


if __name__ == "__main__":
    unittest.main()
