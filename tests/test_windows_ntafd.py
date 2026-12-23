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
from qiling.os.windows.handle import Handle, HandleManager
from qiling.os.windows.ntafd import (
    AfdSocket, IOCTL_AFD_BIND, IOCTL_AFD_EVENT_SELECT, IOCTL_AFD_GET_EVENTS, IOCTL_AFD_GETSOCKNAME, IOCTL_AFD_LISTEN, IOCTL_AFD_POLL, IOCTL_AFD_WINE_ACCEPT,
    IOCTL_AFD_WINE_CONNECT, IOCTL_AFD_WINE_CREATE, IOCTL_AFD_WINE_FIONBIO, IOCTL_AFD_WINE_FIONREAD, IOCTL_AFD_WINE_GET_INFO, IOCTL_AFD_WINE_GETPEERNAME,
    IOCTL_AFD_WINE_RECVMSG, IOCTL_AFD_WINE_SENDMSG, IOCTL_AFD_WINE_SHUTDOWN, POLL_ACCEPT, POLL_CONNECT, POLL_HUP, POLL_READ, POLL_WRITE, SO_RCVTIMEO_SET,
    STATUS_CANCELLED, STATUS_CONNECTION_REFUSED, STATUS_DEVICE_NOT_READY, STATUS_IO_TIMEOUT, STATUS_PENDING, STATUS_SHARING_VIOLATION, STATUS_TIMEOUT, afd_ioctl,
    network_of, open_afd, register, sockaddr_in
)
from qiling.os.windows.const import STATUS_BUFFER_OVERFLOW, STATUS_SUCCESS
from qiling.os.windows.ntconsole import register as register_console
from qiling.os.windows.ntsync import NtEvent, NOTIFICATION_EVENT
from qiling.os.windows.ntsyscall import NtSyscallDispatcher, NtSyscallTable, PythonBackend
from qiling.os.windows.machine import Machine
from qiling.os.windows.vnet import Server

NTDEVICEIOCONTROLFILE = 0x3d

SOCK_STREAM, SOCK_DGRAM = 1, 2
WINE_AFD_IOC = lambda function: 0x12 << 16 | function << 2


class NtAfdTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"

    BASE = 0x30000000
    STACK = BASE + 0x100
    IOSB = BASE + 0x200
    IN = BASE + 0x400
    OUT = BASE + 0x1000
    DATA = BASE + 0x4000       # buffers of the program

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling(code=b'\x90' * 8, rootfs=cls.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)
        cls.ql.mem.map(cls.BASE, 0x10000)

    def setUp(self) -> None:
        ql = self.ql
        ql.os.handle_manager = HandleManager()

        for name in ('network', 'afd_sockets'):
            if hasattr(ql.os, name):
                delattr(ql.os, name)

        ql.os.thread_manager.timers.clear()

        self.network = network_of(ql)
        self.spent = []
        self.network.spend = self.spent.append

        backend = PythonBackend()
        register_console(backend)
        register(backend)
        self.dispatcher = NtSyscallDispatcher(NtSyscallTable({NTDEVICEIOCONTROLFILE: 'NtDeviceIoControlFile'}), backend)

        ql.mem.write(self.BASE, b'\x00' * 0x10000)

    def add(self, obj) -> int:
        handle = Handle(obj=obj)
        self.ql.os.handle_manager.append(handle)

        return handle.id

    def event(self) -> int:
        return self.add(NtEvent(NOTIFICATION_EVENT, False))

    def signaled(self, event: int) -> bool:
        return self.ql.os.handle_manager.get(event).obj.state

    def ioctl(self, handle: int, code: int, request: bytes = b'', out_length: int = 0, event: int = 0) -> int:
        ql = self.ql
        ql.mem.write(self.IN, request or b'\x00')

        regs = ql.arch.regs
        regs.eax = NTDEVICEIOCONTROLFILE

        for reg, value in zip(('r10', 'rdx', 'r8', 'r9'), (handle, event, 0, 0)):
            regs.write(reg, value)

        regs.rsp = self.STACK

        for i, value in enumerate((self.IOSB, code, self.IN, len(request), self.OUT, out_length)):
            ql.mem.write_ptr(self.STACK + 0x28 + i * 8, value)

        self.dispatcher(ql)

        return regs.eax

    def io_status(self) -> tuple:
        return struct.unpack('<QQ', bytes(self.ql.mem.read(self.IOSB, 16)))

    def out(self, size: int) -> bytes:
        return bytes(self.ql.mem.read(self.OUT, size))

    def socket(self, kind: int = SOCK_STREAM) -> int:
        handle = self.add(open_afd(self.ql))

        status = self.ioctl(handle, IOCTL_AFD_WINE_CREATE, struct.pack('<iiiI', 2, kind, 0, 0))
        self.assertEqual(status, STATUS_SUCCESS)

        return handle

    def bind(self, handle: int, address: str = '127.0.0.1', port: int = 0) -> tuple:
        self.assertEqual(self.ioctl(handle, IOCTL_AFD_BIND, struct.pack('<i', 0) + sockaddr_in(address, port), 16), STATUS_SUCCESS)

        return self.name(handle)

    def name(self, handle: int, code: int = IOCTL_AFD_GETSOCKNAME) -> tuple:
        self.assertEqual(self.ioctl(handle, code, b'', 16), STATUS_SUCCESS)
        family, port, address = struct.unpack('<HH4s', self.out(8))

        return '.'.join(str(byte) for byte in address), struct.unpack('>H', struct.pack('<H', port))[0]

    def connect(self, handle: int, address: str, port: int, event: int = 0) -> int:
        params = struct.pack('<ii', 16, 1) + sockaddr_in(address, port)

        return self.ioctl(handle, IOCTL_AFD_WINE_CONNECT, params, 0, event)

    def listener(self, port: int = 8080) -> int:
        handle = self.socket()
        self.bind(handle, '127.0.0.1', port)
        self.assertEqual(self.ioctl(handle, IOCTL_AFD_LISTEN, struct.pack('<iii', 0, 5, 0)), STATUS_SUCCESS)

        return handle

    def accept(self, listener: int, event: int = 0) -> int:
        status = self.ioctl(listener, IOCTL_AFD_WINE_ACCEPT, b'', 4, event)

        return struct.unpack('<I', self.out(4))[0] if status == STATUS_SUCCESS else status

    def connected_pair(self, port: int = 8080) -> tuple:
        listener = self.listener(port)
        client = self.socket()

        self.assertEqual(self.connect(client, '127.0.0.1', port), STATUS_SUCCESS)

        return client, self.accept(listener), listener

    def send(self, handle: int, data: bytes, to: tuple = None) -> int:
        ql = self.ql
        ql.mem.write(self.DATA, data)
        ql.mem.write(self.DATA + 0x800, struct.pack('<I4xQ', len(data), self.DATA))

        addr_ptr = addr_len = 0

        if to:
            ql.mem.write(self.DATA + 0x900, sockaddr_in(*to))
            addr_ptr, addr_len = self.DATA + 0x900, 16

        return self.ioctl(handle, IOCTL_AFD_WINE_SENDMSG, struct.pack('<QIIiIQ', addr_ptr, addr_len, 0, 0, 1, self.DATA + 0x800))

    def receive(self, handle: int, size: int = 100, event: int = 0, flags: int = 0, parts: int = 1, with_address: bool = False) -> int:
        """Ask for `size` bytes in `parts` buffers of the program, that start at DATA + 0x1000 and are 0x100 apart"""

        ql = self.ql
        per_part = size // parts

        for i in range(parts):
            ql.mem.write(self.DATA + 0xa00 + 16 * i, struct.pack('<I4xQ', per_part, self.DATA + 0x1000 + 0x100 * i))

        ql.mem.write_ptr(self.DATA + 0xf00, flags, 4)
        ql.mem.write(self.DATA + 0x1f00, b'\x00' * 32)

        params = struct.pack('<QQQQiIQ', 0, self.DATA + 0x1f00 if with_address else 0, self.DATA + 0x1f20 if with_address else 0, self.DATA + 0xf00, 0, parts, self.DATA + 0xa00)

        return self.ioctl(handle, IOCTL_AFD_WINE_RECVMSG, params, 0, event)

    def received(self, size: int, part: int = 0) -> bytes:
        return bytes(self.ql.mem.read(self.DATA + 0x1000 + 0x100 * part, size))

    # --- the tests

    def test_a_socket_is_made_bound_and_has_a_name(self):
        handle = self.socket()

        self.assertEqual(self.ioctl(handle, IOCTL_AFD_WINE_GET_INFO, b'', 12), STATUS_SUCCESS)
        self.assertEqual(struct.unpack('<iii', self.out(12)), (2, 1, 6))

        self.assertEqual(self.bind(handle, '127.0.0.1', 4000), ('127.0.0.1', 4000))
        self.assertEqual(self.ioctl(self.socket(), IOCTL_AFD_BIND, struct.pack('<i', 0) + sockaddr_in('127.0.0.1', 4000), 16), STATUS_SHARING_VIOLATION)

    def test_a_socket_that_is_not_ipv4_or_not_a_stream_or_datagram_is_not_made(self):
        handle = self.add(open_afd(self.ql))

        self.assertNotEqual(self.ioctl(handle, IOCTL_AFD_WINE_CREATE, struct.pack('<iiiI', 23, 1, 0, 0)), STATUS_SUCCESS)

        # raw sockets are not allowed
        self.assertEqual(self.ioctl(handle, IOCTL_AFD_WINE_CREATE, struct.pack('<iiiI', 2, 3, 1, 0)), 0xC0000022)

    def test_two_sockets_connect_accept_and_exchange_data(self):
        client, server, _ = self.connected_pair()

        self.assertEqual(self.send(client, b'hello server'), STATUS_SUCCESS)
        self.assertEqual(self.io_status()[1], 12)

        self.assertEqual(self.receive(server), STATUS_SUCCESS)
        self.assertEqual(self.io_status()[1], 12)
        self.assertEqual(self.received(12), b'hello server')

        self.assertEqual(self.name(client, IOCTL_AFD_WINE_GETPEERNAME), ('127.0.0.1', 8080))
        self.assertEqual(self.name(server, IOCTL_AFD_WINE_GETPEERNAME)[0], '127.0.0.1')

    def test_a_connection_to_nobody_is_refused_and_to_far_away_times_out(self):
        self.assertEqual(self.connect(self.socket(), '127.0.0.1', 9), STATUS_CONNECTION_REFUSED)
        self.assertEqual(self.connect(self.socket(), '203.0.113.9', 443), STATUS_IO_TIMEOUT)
        self.assertEqual(len(self.spent), 1)

    def test_a_receive_that_finds_nothing_waits_until_the_data_comes(self):
        client, server, _ = self.connected_pair()
        done = self.event()

        self.assertEqual(self.receive(server, event=done), STATUS_PENDING)
        self.assertFalse(self.signaled(done))
        self.assertEqual(self.io_status()[0], STATUS_PENDING)

        self.send(client, b'late')

        self.assertTrue(self.signaled(done))
        self.assertEqual(self.io_status(), (STATUS_SUCCESS, 4))
        self.assertEqual(self.received(4), b'late')

    def test_the_event_of_a_request_is_cleared_when_it_starts(self):
        client, server, _ = self.connected_pair()
        done = self.event()

        self.ql.os.handle_manager.get(done).obj.state = True
        self.send(client, b'x')

        self.assertEqual(self.receive(server, event=done), STATUS_SUCCESS)
        # done at once, so it is set again
        self.assertTrue(self.signaled(done))

        self.assertEqual(self.receive(server, event=done), STATUS_PENDING)
        self.assertFalse(self.signaled(done))

    def test_a_non_blocking_socket_says_that_it_would_block(self):
        client, server, listener = self.connected_pair()

        self.assertEqual(self.ioctl(server, IOCTL_AFD_WINE_FIONBIO, struct.pack('<I', 1)), STATUS_SUCCESS)
        self.assertEqual(self.receive(server), STATUS_DEVICE_NOT_READY)

        self.assertEqual(self.ioctl(listener, IOCTL_AFD_WINE_FIONBIO, struct.pack('<I', 1)), STATUS_SUCCESS)
        self.assertEqual(self.accept(listener), STATUS_DEVICE_NOT_READY)

    def test_an_accept_waits_for_the_connection(self):
        listener = self.listener()
        done = self.event()

        self.assertEqual(self.ioctl(listener, IOCTL_AFD_WINE_ACCEPT, b'', 4, done), STATUS_PENDING)

        client = self.socket()
        self.connect(client, '127.0.0.1', 8080)

        self.assertTrue(self.signaled(done))
        accepted = struct.unpack('<I', self.out(4))[0]
        self.assertEqual(self.name(accepted, IOCTL_AFD_WINE_GETPEERNAME)[0], '127.0.0.1')

    def test_the_end_of_the_stream_completes_a_receive_with_nothing(self):
        client, server, _ = self.connected_pair()
        done = self.event()

        self.assertEqual(self.receive(server, event=done), STATUS_PENDING)
        self.ql.os.handle_manager.get(client).obj.close()

        self.assertTrue(self.signaled(done))
        self.assertEqual(self.io_status(), (STATUS_SUCCESS, 0))

    def test_a_receive_that_has_a_timeout_ends_with_it(self):
        client, server, _ = self.connected_pair()
        manager = self.ql.os.thread_manager
        done = self.event()

        self.assertEqual(self.ioctl(server, WINE_AFD_IOC(231), struct.pack('<I', 250)), STATUS_SUCCESS)
        self.assertEqual(self.receive(server, event=done), STATUS_PENDING)

        manager.fire_timers()
        self.assertFalse(self.signaled(done))

        manager.clock_skew += 300_000_000
        manager.fire_timers()

        self.assertTrue(self.signaled(done))
        self.assertEqual(self.io_status()[0], STATUS_IO_TIMEOUT)

    def test_a_timer_does_not_fire_for_a_request_that_was_completed(self):
        client, server, _ = self.connected_pair()
        manager = self.ql.os.thread_manager

        self.ioctl(server, WINE_AFD_IOC(231), struct.pack('<I', 250))
        self.receive(server, event=self.event())
        self.assertEqual(len(manager.timers), 1)

        self.send(client, b'in time')
        self.assertEqual(manager.timers, [])
        self.assertEqual(self.io_status()[0], STATUS_SUCCESS)

    def test_closing_a_socket_cancels_what_waits_on_it(self):
        client, server, _ = self.connected_pair()
        done = self.event()

        self.receive(server, event=done)
        self.ql.os.handle_manager.get(server).obj.close()

        self.assertTrue(self.signaled(done))
        self.assertEqual(self.io_status()[0], STATUS_CANCELLED)

    def test_a_receive_fills_the_buffers_one_after_the_other(self):
        client, server, _ = self.connected_pair()
        self.send(client, b'0123456789')

        self.assertEqual(self.receive(server, size=8, parts=2), STATUS_SUCCESS)
        self.assertEqual((self.received(4, 0), self.received(4, 1)), (b'0123', b'4567'))

        self.assertEqual(self.ioctl(server, IOCTL_AFD_WINE_FIONREAD, b'', 4), STATUS_SUCCESS)
        self.assertEqual(struct.unpack('<I', self.out(4))[0], 2)

    def test_a_receive_that_waits_for_all_waits_until_the_buffer_is_full(self):
        client, server, _ = self.connected_pair()
        done = self.event()

        self.send(client, b'abc')
        self.assertEqual(self.receive(server, size=6, flags=0x8, event=done), STATUS_PENDING)

        self.send(client, b'def')

        self.assertTrue(self.signaled(done))
        self.assertEqual(self.received(6), b'abcdef')

    def test_datagrams_say_where_they_came_from_and_a_cut_one_says_so(self):
        receiver, sender = self.socket(SOCK_DGRAM), self.socket(SOCK_DGRAM)
        self.bind(receiver, '0.0.0.0', 5353)

        self.assertEqual(self.send(sender, b'0123456789', ('127.0.0.1', 5353)), STATUS_SUCCESS)

        self.assertEqual(self.receive(receiver, size=4, with_address=True), STATUS_BUFFER_OVERFLOW)
        self.assertEqual(self.io_status()[1], 4)
        self.assertEqual(self.received(4), b'0123')

        family, port, address = struct.unpack('<HH4s', bytes(self.ql.mem.read(self.DATA + 0x1f00, 8)))
        self.assertEqual((family, address), (2, bytes([127, 0, 0, 1])))

    def test_a_made_up_server_answers_a_client_of_the_process(self):
        class Banner(Server):
            def connected(self, connection):
                return b'220 ready\r\n'

            def received(self, connection, data):
                return b'250 ' + data

        self.network.add_server('203.0.113.5', 25, Banner())
        client = self.socket()

        self.assertEqual(self.connect(client, '203.0.113.5', 25), STATUS_SUCCESS)
        self.receive(client)
        self.assertEqual(self.received(11), b'220 ready\r\n')

        self.send(client, b'HELO')
        self.receive(client)
        self.assertEqual(self.received(8), b'250 HELO')

    def test_the_servers_of_the_machine_file_answer(self):
        machine = Machine.from_dict({'servers': [{'address': '203.0.113.5', 'port': 25, 'protocol': 'tcp', 'greeting': '220 ready\r\n', 'reply': '250 ok\r\n'},
                                                 {'port': 7, 'echo': True}]})
        self.ql.os.machine = machine
        self.addCleanup(delattr, self.ql.os, 'machine')
        delattr(self.ql.os, 'network')
        self.network = network_of(self.ql)

        client = self.socket()
        self.assertEqual(self.connect(client, '203.0.113.5', 25), STATUS_SUCCESS)
        self.receive(client)
        self.assertEqual(self.received(11), b'220 ready\r\n')

        self.send(client, b'HELO')
        self.receive(client)
        self.assertEqual(self.received(8), b'250 ok\r\n')

        # any address, and a datagram too
        echo = self.socket(SOCK_DGRAM)
        self.send(echo, b'ping', ('198.51.100.9', 7))
        self.receive(echo)
        self.assertEqual(self.received(4), b'ping')

    def poll(self, entries: list, timeout: int = 0, event: int = 0) -> tuple:
        """entries: (handle, flags); the answer is the status and the flags of each"""

        request = struct.pack('<qIB3x', timeout, len(entries), 0) + b''.join(struct.pack('<Qii', handle, flags, 0) for handle, flags in entries)
        status = self.ioctl(entries[0][0], IOCTL_AFD_POLL, request, len(request), event)

        return status, [struct.unpack_from('<Qii', self.out(16 + 16 * len(entries)), 16 + 16 * i)[1] for i in range(len(entries))]

    def test_poll_tells_which_sockets_are_ready(self):
        client, server, listener = self.connected_pair()
        spare = self.listener(8081)

        wanted = POLL_READ | POLL_ACCEPT | POLL_HUP

        status, flags = self.poll([(server, wanted), (client, wanted), (spare, wanted)])
        self.assertEqual(status, STATUS_TIMEOUT)
        self.assertEqual(flags, [0, 0, 0])

        # a connected socket can be written to
        self.assertEqual(self.poll([(client, POLL_WRITE)]), (STATUS_SUCCESS, [POLL_WRITE]))

        other = self.socket()
        self.connect(other, '127.0.0.1', 8081)
        self.send(client, b'x')

        status, flags = self.poll([(server, wanted), (client, wanted), (spare, wanted)])
        self.assertEqual(status, STATUS_SUCCESS)
        self.assertEqual(flags, [POLL_READ, 0, POLL_ACCEPT])

    def test_a_poll_with_a_timeout_waits_for_a_socket_or_for_the_time(self):
        client, server, _ = self.connected_pair()
        manager = self.ql.os.thread_manager
        done = self.event()

        # 200 ms, in negative 100ns units
        status, _ = self.poll([(server, POLL_READ)], timeout=-2_000_000, event=done)
        self.assertEqual(status, STATUS_PENDING)

        self.send(client, b'data')
        self.assertTrue(self.signaled(done))
        self.assertEqual(self.io_status()[0], STATUS_SUCCESS)

        self.ioctl(server, IOCTL_AFD_WINE_FIONREAD, b'', 4)
        self.receive(server)

        done = self.event()
        self.assertEqual(self.poll([(server, POLL_READ)], timeout=-2_000_000, event=done)[0], STATUS_PENDING)

        manager.clock_skew += 300_000_000
        manager.fire_timers()

        self.assertTrue(self.signaled(done))
        self.assertEqual(self.io_status()[0], STATUS_TIMEOUT)
        self.assertEqual([struct.unpack_from('<Qii', self.out(32), 16)[1]], [0])

    def test_a_poll_of_a_socket_that_ended_says_so(self):
        client, server, _ = self.connected_pair()
        self.ql.os.handle_manager.get(client).obj.close()

        status, flags = self.poll([(server, POLL_READ | POLL_HUP)])

        self.assertEqual((status, flags), (STATUS_SUCCESS, [POLL_READ | POLL_HUP]))

    def test_a_non_blocking_connect_says_it_would_block_and_is_complete_when_polled(self):
        listener = self.listener()
        client = self.socket()

        self.ioctl(client, IOCTL_AFD_WINE_FIONBIO, struct.pack('<I', 1))
        self.assertEqual(self.connect(client, '127.0.0.1', 8080), STATUS_DEVICE_NOT_READY)

        status, flags = self.poll([(client, POLL_WRITE | POLL_CONNECT)])
        self.assertEqual((status, flags), (STATUS_SUCCESS, [POLL_WRITE | POLL_CONNECT]))

        # the connection is told once
        self.assertEqual(self.poll([(client, POLL_WRITE | POLL_CONNECT)])[1], [POLL_WRITE])

    def test_events_that_were_selected_are_signaled_and_asked_for(self):
        client, server, _ = self.connected_pair()
        wake = self.event()

        self.assertEqual(self.ioctl(server, IOCTL_AFD_EVENT_SELECT, struct.pack('<Qi4x', wake, POLL_READ)), STATUS_SUCCESS)
        self.assertFalse(self.signaled(wake))

        self.send(client, b'ping')
        self.assertTrue(self.signaled(wake))

        self.ql.os.handle_manager.get(wake).obj.state = False
        self.assertEqual(self.ioctl(server, IOCTL_AFD_GET_EVENTS, b'', 56), STATUS_SUCCESS)
        self.assertEqual(struct.unpack_from('<i', self.out(56))[0], POLL_READ)

    def test_options_are_kept_and_the_receive_timeout_is_one_of_them(self):
        handle = self.socket()

        # the default buffer, then one that was set
        self.assertEqual(self.ioctl(handle, WINE_AFD_IOC(230), b'', 4), STATUS_SUCCESS)
        self.assertEqual(struct.unpack('<I', self.out(4))[0], 65536)

        self.assertEqual(self.ioctl(handle, WINE_AFD_IOC(229), struct.pack('<I', 8192)), STATUS_SUCCESS)
        self.ioctl(handle, WINE_AFD_IOC(230), b'', 4)
        self.assertEqual(struct.unpack('<I', self.out(4))[0], 8192)

        # an address that can be reused
        self.ioctl(handle, WINE_AFD_IOC(234), struct.pack('<I', 1))
        self.ioctl(handle, WINE_AFD_IOC(233), b'', 4)
        self.assertEqual(struct.unpack('<I', self.out(4))[0], 1)

    def test_shutting_down_the_sending_side_ends_the_stream_for_the_peer(self):
        client, server, _ = self.connected_pair()
        done = self.event()

        self.receive(server, event=done)
        self.assertEqual(self.ioctl(client, IOCTL_AFD_WINE_SHUTDOWN, struct.pack('<i', 1)), STATUS_SUCCESS)

        self.assertTrue(self.signaled(done))
        self.assertEqual(self.io_status(), (STATUS_SUCCESS, 0))

    def test_what_is_not_a_socket_or_not_implemented_is_told(self):
        handle = self.add(open_afd(self.ql))

        # not made a socket yet
        self.assertNotEqual(self.ioctl(handle, IOCTL_AFD_WINE_GET_INFO, b'', 12), STATUS_SUCCESS)

        socket = self.socket()
        self.assertEqual(self.ioctl(socket, WINE_AFD_IOC(213), b'', 100), 0xC00000BB)


if __name__ == "__main__":
    unittest.main()
