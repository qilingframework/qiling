#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""The network store interface device (\\\\.\\Nsi), as far as ping and ipconfig need it: the ICMP echo ioctl that iphlpapi's IcmpSendEcho makes, and the tables
of adapters, addresses and routes (`ntnsitables.py`).

On Wine the unix half of the nsiproxy driver sends a real ICMP packet. Here nothing leaves the emulator: the destinations that
answer are the loopback addresses (127.0.0.0/8), with the time and TTL a Windows machine gives for them; any other destination does
not answer, and the time that the request would have waited for is spent on the clock of the emulator. Layouts are those of
Wine 10.0 (include/wine/nsi.h, dlls/nsiproxy.sys/icmp_echo.c), for 64 bit callers.

Not supported: the other requests of the device (connections, notifications), APC routines (ping asynchronously), IPv6 and real packets.
"""

import struct

from qiling import Qiling
from qiling.os.windows import ntconsole, ntnsitables
from qiling.os.windows.const import STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS
from qiling.os.windows.ntfile import set_io_status
from qiling.os.windows.machine import current
from qiling.os.windows.nthandles import lookup_handle
from qiling.os.windows.ntsync import NtEvent
from qiling.os.windows.ntsyscall import NtSyscallArgs, PythonBackend

# CTL_CODE(FILE_DEVICE_NETWORK, 0x403, METHOD_BUFFERED, FILE_ANY_ACCESS)
IOCTL_NSIPROXY_WINE_ICMP_ECHO = 0x12 << 16 | 0x403 << 2

AF_INET = 2

# IP_STATUS
IP_SUCCESS = 0
IP_BUF_TOO_SMALL = 11001
IP_REQ_TIMED_OUT = 11010

# struct nsiproxy_icmp_echo, for a 64 bit caller: two SOCKADDR_INET of 28 bytes (the second is the destination), where the reply goes,
# the bits of the caller, TTL, TOS and flags, the sizes of the options and of the data and the timeout in milliseconds; the options
# and the data follow
REQUEST_SIZE = 80

# struct icmp_echo_reply_64: address, status, round trip time, size of the data, number of replies, where the data is, and the options
# (TTL, TOS, flags, size, where they are)
REPLY_FORMAT = '<IIIHHQBBBB4xQ'
REPLY_SIZE = 40

# what a Windows machine answers for itself
LOOPBACK_TTL = 128


def nsi_ioctl(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtDeviceIoControlFile on the Nsi device"""

    event, apc, iosb, code, in_buffer, in_length, out_buffer, out_length = args[1], args[2], args[4], args[5] & 0xffffffff, args[6], args[7] & 0xffffffff, args[8], args[9] & 0xffffffff

    tables = ntnsitables.answer(current(ql)[0], code, bytes(ql.mem.read(in_buffer, in_length)), out_length) if code != IOCTL_NSIPROXY_WINE_ICMP_ECHO else None

    if tables is not None:
        status, data = tables

        if data:
            ql.mem.write(out_buffer, data)

        return complete(ql, event, iosb, status, len(data))

    if code != IOCTL_NSIPROXY_WINE_ICMP_ECHO:
        ql.log.warning(f'nsi device control {code:#x} is not implemented')

        return set_io_status(ql, iosb, STATUS_NOT_IMPLEMENTED)

    if apc:
        ql.log.warning('an ICMP echo with an APC routine is not implemented')

        return set_io_status(ql, iosb, STATUS_NOT_IMPLEMENTED)

    if in_length < REQUEST_SIZE:
        return set_io_status(ql, iosb, STATUS_INVALID_PARAMETER)

    request = bytes(ql.mem.read(in_buffer, in_length))
    # the destination is the second address
    family, = struct.unpack('<H', request[28:30])
    address = request[32:36]
    reply_ptr, bits, ttl, tos, flags, option_size, request_size, timeout = struct.unpack('<QBBBBIII', request[56:REQUEST_SIZE])

    if family != AF_INET or bits != 64:
        return set_io_status(ql, iosb, STATUS_INVALID_PARAMETER)

    padded_options = (option_size + 3) & ~3
    payload = request[REQUEST_SIZE + padded_options:REQUEST_SIZE + padded_options + request_size]

    # the reply has the room for the data of the request, and the 8 bytes of an ICMP error
    if out_length < REPLY_SIZE + 8 + request_size:
        data = struct.pack(REPLY_FORMAT, 0, IP_BUF_TOO_SMALL, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    elif address[0] == 127:
        data = struct.pack(REPLY_FORMAT, int.from_bytes(address, 'little'), IP_SUCCESS, 0, len(payload), 1, reply_ptr + REPLY_SIZE, LOOPBACK_TTL, 0, 0, 0, reply_ptr + REPLY_SIZE) + payload
    else:
        # nobody answers: the wait is spent on the clock, without the emulator sleeping
        ql.os.thread_manager.clock_skew += timeout * 1_000_000

        data = struct.pack(REPLY_FORMAT, 0, IP_REQ_TIMED_OUT, 0, 0, 0, 0, 0, 0, 0, 0, 0)

    ql.mem.write(out_buffer, data)

    return complete(ql, event, iosb, STATUS_SUCCESS, len(data))


def complete(ql: Qiling, event: int, iosb: int, status: int, information: int) -> int:
    """The request is done: an event that was given is signaled"""

    handle = lookup_handle(ql, event) if event else None

    if handle is not None and isinstance(handle.obj, NtEvent):
        handle.obj.state = True
        ql.os.thread_manager.wake_waiters()

    return set_io_status(ql, iosb, status, information)


def register(backend: PythonBackend) -> None:
    ntconsole.DEVICE_IOCTLS['nsi'] = nsi_ioctl
