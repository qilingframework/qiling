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
    AI_CANONNAME,
    AI_NUMERICHOST,
    AI_PASSIVE,
    ERROR_INSUFFICIENT_BUFFER,
    NI_NAMEREQD,
    NI_NUMERICHOST,
    NI_NUMERICSERV,
    WS_UNIX_GETADDRINFO,
    WS_UNIX_GETHOSTBYADDR,
    WS_UNIX_GETNAMEINFO,
    WSAEAFNOSUPPORT,
    WSATYPE_NOT_FOUND,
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

    def test_localhost_is_the_loopback_address_and_the_name_of_the_computer_is_the_address_of_its_adapter(self):
        for name in ('localhost', 'LOCALHOST'):
            self.assertEqual(self.lookup(name), 0, name)
            self.assertEqual(self.host()[3], [b'\x7f\x00\x00\x01'], name)

        for name in (self.ql.os.profile.get('SYSTEM', 'computername'), self.ql.os.profile.get('SYSTEM', 'computername').upper() + '.'):
            self.assertEqual(self.lookup(name), 0, name)
            self.assertEqual(self.host()[3], [bytes([192, 168, 1, 50])], name)

    def test_the_hosts_of_the_machine_resolve_and_nothing_else_does(self):
        machine = Machine()
        machine.hosts = {'update.example.com': '203.0.113.7'}
        self.ql.os.machine = machine
        self.addCleanup(delattr, self.ql.os, 'machine')

        self.assertEqual(self.lookup('Update.Example.com'), 0)
        self.assertEqual(self.host()[3], [bytes([203, 0, 113, 7])])
        self.assertEqual(self.lookup('other.example.com'), WSAHOST_NOT_FOUND)

    def test_other_names_are_not_found(self):
        self.assertEqual(self.lookup('nosuch.example'), WSAHOST_NOT_FOUND)

    def test_a_buffer_that_is_too_small_is_told_how_big_it_has_to_be(self):
        self.assertEqual(self.lookup('localhost', room=16), ERROR_INSUFFICIENT_BUFFER)

        needed = self.ql.mem.read_ptr(self.SIZE, 4)
        self.assertGreater(needed, 16)

        self.assertEqual(self.lookup('localhost', room=needed), 0)

    # --- getaddrinfo, gethostbyaddr and getnameinfo, with room of their own

    AREA = 0x30000000

    def area(self) -> int:
        if not self.ql.mem.is_mapped(self.AREA, 0x1000):
            self.ql.mem.map(self.AREA, 0x4000)

        self.ql.mem.write(self.AREA, b'\x00' * 0x4000)

        return self.AREA

    def addrinfo(self, node, service=None, flags=0, family=0, kind=0, room=0x400) -> tuple:
        base = self.area()
        ql = self.ql

        strings = {}

        for name, value in (('node', node), ('service', service)):
            if value is not None:
                strings[name] = base + 0x100 + len(strings) * 0x80
                ql.mem.write(strings[name], value.encode() + b'\x00')

        hints = base + 0x200
        ql.mem.write(hints, struct.pack('<iiii', flags, family, kind, 0))
        ql.mem.write_ptr(base + 0x240, room, 4)
        ql.mem.write(base, struct.pack('<QQQQQ', strings.get('node', 0), strings.get('service', 0), hints, base + 0x1000, base + 0x240))

        status = WS2_32[WS_UNIX_GETADDRINFO](ql, base)

        entries = []
        at = base + 0x1000

        while status == 0 and at:
            flags_, family_, kind_, protocol_, length, canon, addr, following = struct.unpack('<iiiiQQQQ', bytes(ql.mem.read(at, 48)))
            _, port, ip = struct.unpack('<HH4s', bytes(ql.mem.read(addr, 8)))
            entries.append((family_, kind_, protocol_, length, struct.unpack('>H', struct.pack('<H', port))[0], '.'.join(str(b) for b in ip), ql.mem.string(canon) if canon else None))
            at = following

        return status, entries

    def test_getaddrinfo_gives_an_entry_for_each_kind_of_socket_unless_one_is_asked_for(self):
        status, entries = self.addrinfo('localhost', 'http')

        self.assertEqual(status, 0)
        self.assertEqual(entries, [(2, 1, 6, 16, 80, '127.0.0.1', None), (2, 2, 17, 16, 80, '127.0.0.1', None), (2, 3, 0, 16, 80, '127.0.0.1', None)])

        self.assertEqual(self.addrinfo('127.0.0.5', '8080', kind=1)[1], [(2, 1, 6, 16, 8080, '127.0.0.5', None)])

    def test_getaddrinfo_names_the_machine_and_says_what_it_does_not_know(self):
        self.assertEqual(self.addrinfo('localhost', None, flags=AI_CANONNAME, kind=1)[1], [(2, 1, 6, 16, 0, '127.0.0.1', 'localhost')])

        # no node is the loopback, or any address for a server
        self.assertEqual(self.addrinfo(None, '80', kind=1)[1][0][5], '127.0.0.1')
        self.assertEqual(self.addrinfo(None, '80', flags=AI_PASSIVE, kind=1)[1][0][5], '0.0.0.0')

        self.assertEqual(self.addrinfo('nosuch.example', '80')[0], WSAHOST_NOT_FOUND)
        self.assertEqual(self.addrinfo('localhost', 'nosuchservice')[0], WSATYPE_NOT_FOUND)
        self.assertEqual(self.addrinfo('localhost', '80', family=23)[0], WSAEAFNOSUPPORT)
        self.assertEqual(self.addrinfo('localhost', '80', flags=AI_NUMERICHOST)[0], WSAHOST_NOT_FOUND)

    def test_getaddrinfo_with_too_little_room_says_how_much_there_has_to_be(self):
        status, _ = self.addrinfo('localhost', '80', room=10)

        self.assertEqual(status, ERROR_INSUFFICIENT_BUFFER)
        self.assertEqual(self.ql.mem.read_ptr(self.AREA + 0x240, 4), 3 * (48 + 16))

    def test_an_address_has_a_name_when_the_machine_knows_one(self):
        machine = Machine()
        machine.hosts = {'update.example.com': '203.0.113.7'}
        self.ql.os.machine = machine
        self.addCleanup(delattr, self.ql.os, 'machine')

        base = self.area()

        def by_address(address: bytes) -> int:
            self.ql.mem.write(base + 0x100, address)
            self.ql.mem.write_ptr(base + 0x80, 0x400, 4)
            self.ql.mem.write(base, struct.pack('<QiiQQ', base + 0x100, 4, 2, base + 0x1000, base + 0x80))

            return WS2_32[WS_UNIX_GETHOSTBYADDR](self.ql, base)

        self.assertEqual(by_address(bytes([203, 0, 113, 7])), 0)
        name_ptr, = struct.unpack_from('<Q', bytes(self.ql.mem.read(base + 0x1000, 8)))
        self.assertEqual(self.ql.mem.string(name_ptr), 'update.example.com')

        self.assertEqual(by_address(bytes([127, 0, 0, 1])), 0)
        self.assertEqual(by_address(bytes([8, 8, 8, 8])), WSAHOST_NOT_FOUND)

    def test_getnameinfo_gives_the_name_and_the_service_of_an_address_or_their_numbers(self):
        base = self.area()

        def info(address: bytes, port: int, flags: int = 0, host_room: int = 64) -> tuple:
            self.ql.mem.write(base + 0x100, struct.pack('<H', 2) + struct.pack('>H', port) + address + bytes(8))
            self.ql.mem.write(base, struct.pack('<QixxxxQIxxxxQIi', base + 0x100, 16, base + 0x200, host_room, base + 0x300, 32, flags))

            status = WS2_32[WS_UNIX_GETNAMEINFO](self.ql, base)

            return status, self.ql.mem.string(base + 0x200), self.ql.mem.string(base + 0x300)

        self.assertEqual(info(bytes([127, 0, 0, 1]), 80), (0, 'localhost', 'http'))
        self.assertEqual(info(bytes([127, 0, 0, 1]), 80, NI_NUMERICHOST | NI_NUMERICSERV), (0, '127.0.0.1', '80'))
        self.assertEqual(info(bytes([8, 8, 8, 8]), 53), (0, '8.8.8.8', 'domain'))
        self.assertEqual(info(bytes([8, 8, 8, 8]), 53, NI_NAMEREQD)[0], WSAHOST_NOT_FOUND)
        self.assertEqual(info(bytes([127, 0, 0, 1]), 80, host_room=4)[0], WSAEFAULT)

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
