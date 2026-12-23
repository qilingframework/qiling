#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""The ancillary function driver (\\Device\\Afd) that Wine's ws2_32 makes its sockets with, over the made-up network of `vnet.py`.

On Wine a socket is a handle that is opened on `\\Device\\Afd` and made a socket by `IOCTL_AFD_WINE_CREATE`; everything else (bind, connect,
send, receive, select) is an ioctl that the server of Wine answers, with the host's sockets. Here they are answered by the sockets of
`vnet.py`: nothing reaches the host, and the other end is another socket of the process, or a made-up server (`ql.os.network.add_server`).

An ioctl either completes at once or, for a socket that waits for something (data, a connection to accept, a ready socket of a select) and is not
non-blocking, stays pending: the status is STATUS_PENDING, the event of the call is cleared, and the request is completed, and the event set,
when the socket changes, or when its timeout (the `SO_RCVTIMEO` of a receive, the timeout of a poll) comes on the clock of the thread manager. ws2_32
waits for the event itself. Layouts and codes are those of Wine 10.0 (include/wine/afd.h, dlls/ws2_32/socket.c), for 64 bit callers.

Supported: TCP-like streams and UDP-like datagrams of IPv4 (create, bind, listen, accept, connect, send, receive, shutdown, names, information),
select and poll, `WSAEventSelect`, the common socket options (kept, not acted on, but for reuse of an address and the timeouts), non-blocking mode.
Not supported: IPv6, raw sockets, out of band data, completion routines and ports, message select, TransmitFile, AcceptEx, and `SIO_GET_INTERFACE_LIST`
and the other requests that say what the machine is made of.
"""

import struct

from typing import Callable, List, Optional, Tuple

from qiling import Qiling
from qiling.os.windows import ntconsole
from qiling.os.windows.const import (
    STATUS_ACCESS_DENIED,
    STATUS_BUFFER_OVERFLOW,
    STATUS_BUFFER_TOO_SMALL,
    STATUS_INVALID_PARAMETER,
    STATUS_NOT_IMPLEMENTED,
    STATUS_SUCCESS
)
from qiling.os.windows.machine import current
from qiling.os.windows.netforward import Forwarder
from qiling.os.windows.ntfile import DEVICE_NAMESPACE, NtDevice, set_io_status
from qiling.os.windows.nthandles import lookup_handle
from qiling.os.windows.ntsync import NtEvent
from qiling.os.windows.ntsyscall import NtSyscallArgs, PythonBackend
from qiling.os.windows.handle import Handle
from qiling.os.windows.vnet import AF_INET, SOCK_DGRAM, SOCK_STREAM, NetError, Network, Socket, StaticServer

STATUS_PENDING = 0x00000103
STATUS_TIMEOUT = 0x00000102
STATUS_CANCELLED = 0xC0000120
STATUS_NOT_SUPPORTED = 0xC00000BB
STATUS_DEVICE_NOT_READY = 0xC00000A3
STATUS_INVALID_CONNECTION = 0xC0000140
STATUS_INVALID_ADDRESS = 0xC0000141
STATUS_INVALID_ADDRESS_COMPONENT = 0xC0000207
STATUS_SHARING_VIOLATION = 0xC0000043
STATUS_CONNECTION_REFUSED = 0xC0000236
STATUS_CONNECTION_ACTIVE = 0xC000023B
STATUS_NETWORK_UNREACHABLE = 0xC000023C
STATUS_IO_TIMEOUT = 0xC00000B5
STATUS_PIPE_DISCONNECTED = 0xC00000B0
STATUS_CONNECTION_RESET = 0xC000020D

# what a failure of the made-up network is for the caller
NET_ERRORS = {
    'refused': STATUS_CONNECTION_REFUSED, 'unreachable': STATUS_NETWORK_UNREACHABLE, 'timeout': STATUS_IO_TIMEOUT, 'addrinuse': STATUS_SHARING_VIOLATION,
    'addrnotavail': STATUS_INVALID_ADDRESS_COMPONENT, 'notconn': STATUS_INVALID_CONNECTION, 'isconn': STATUS_CONNECTION_ACTIVE, 'inval': STATUS_INVALID_PARAMETER,
    'shutdown': STATUS_PIPE_DISCONNECTED, 'reset': STATUS_CONNECTION_RESET, 'wouldblock': STATUS_DEVICE_NOT_READY, 'notsupported': STATUS_NOT_SUPPORTED
}


def _ctl_code(device: int, function: int, method: int) -> int:
    return device << 16 | function << 2 | method


FILE_DEVICE_BEEP, FILE_DEVICE_NETWORK = 0x1, 0x12
METHOD_BUFFERED, METHOD_NEITHER = 0, 3

IOCTL_AFD_BIND = _ctl_code(FILE_DEVICE_BEEP, 0x800, METHOD_NEITHER)
IOCTL_AFD_LISTEN = _ctl_code(FILE_DEVICE_BEEP, 0x802, METHOD_NEITHER)
IOCTL_AFD_POLL = _ctl_code(FILE_DEVICE_BEEP, 0x809, METHOD_BUFFERED)
IOCTL_AFD_GETSOCKNAME = _ctl_code(FILE_DEVICE_BEEP, 0x80b, METHOD_NEITHER)
IOCTL_AFD_EVENT_SELECT = _ctl_code(FILE_DEVICE_BEEP, 0x821, METHOD_NEITHER)
IOCTL_AFD_GET_EVENTS = _ctl_code(FILE_DEVICE_BEEP, 0x822, METHOD_NEITHER)


def _wine(function: int) -> int:
    return _ctl_code(FILE_DEVICE_NETWORK, function, METHOD_BUFFERED)


IOCTL_AFD_WINE_CREATE = _wine(200)
IOCTL_AFD_WINE_ACCEPT = _wine(201)
IOCTL_AFD_WINE_CONNECT = _wine(203)
IOCTL_AFD_WINE_SHUTDOWN = _wine(204)
IOCTL_AFD_WINE_RECVMSG = _wine(205)
IOCTL_AFD_WINE_SENDMSG = _wine(206)
IOCTL_AFD_WINE_FIONBIO = _wine(209)
IOCTL_AFD_WINE_COMPLETE_ASYNC = _wine(210)
IOCTL_AFD_WINE_FIONREAD = _wine(211)
IOCTL_AFD_WINE_SIOCATMARK = _wine(212)
IOCTL_AFD_WINE_GETPEERNAME = _wine(216)
IOCTL_AFD_WINE_GET_INFO = _wine(218)

# the options come in pairs of a get and a set code (some have only one); a program that sets an option and asks for it again gets what it set
OPTION_PAIRS = ((220, 221), (223, 224), (225, 226), (227, 228), (230, 229), (232, 231), (233, 234), (236, 235), (237, 238), (242, 243), (246, 247), (248, 249), (250, 251),
                (252, 253), (254, 255), (256, 257), (258, 259), (260, 261), (263, 264), (266, 267), (269, 270), (271, 272), (273, 274), (275, 276), (277, 278), (279, 280),
                (281, 282), (284, 285), (286, 287), (288, 289), (290, 291), (293, 294), (295, 296), (297, 298), (299, 300), (301, 302), (303, 304))

SET_OPTIONS = {_wine(code) for _, code in OPTION_PAIRS} | {_wine(239), _wine(240), _wine(241), _wine(244), _wine(245), _wine(262), _wine(265), _wine(268), _wine(282)}
GET_OPTIONS = {_wine(code) for code in range(219, 305)} - SET_OPTIONS
SET_OF = {_wine(get): _wine(set_) for get, set_ in OPTION_PAIRS}

SO_ACCEPTCONN_GET, SO_ERROR_GET, SO_CONNECT_TIME_GET = _wine(219), _wine(222), _wine(292)
SO_REUSEADDR_SET, SO_REUSEADDR_GET = _wine(234), _wine(233)
SO_RCVTIMEO_SET = _wine(231)

# the values that a socket has for an option that nobody set: the sizes of the buffers, the time to live, and the multicast defaults
OPTION_DEFAULTS = {_wine(230): 65536, _wine(236): 65536, _wine(260): 128, _wine(252): 1, _wine(250): 1}

# AFD_POLL_*
POLL_READ, POLL_OOB, POLL_WRITE, POLL_HUP, POLL_RESET, POLL_CLOSE, POLL_CONNECT, POLL_ACCEPT, POLL_CONNECT_ERR = 0x1, 0x2, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100

MSG_PEEK = 0x2
MSG_WAITALL = 0x8
MSG_PARTIAL = 0x8000

POLL_PARAMS_HEADER = 16
POLL_SOCKET_SIZE = 16
TIMEOUT_INFINITE = (1 << 63) - 1

SOCKADDR_IN_SIZE = 16


def sockaddr_in(address: str, port: int) -> bytes:
    # the family is in the order of the host, the port in network order
    return struct.pack('<H', AF_INET) + struct.pack('>H', port) + bytes(int(part) for part in address.split('.')) + bytes(8)


def parse_sockaddr(data: bytes) -> Optional[Tuple[str, int]]:
    """(address, port) of a sockaddr_in, or None if it is not one"""

    if len(data) < SOCKADDR_IN_SIZE:
        return None

    if struct.unpack('<H', data[:2])[0] != AF_INET:
        return None

    return '.'.join(str(byte) for byte in data[4:8]), struct.unpack('>H', data[2:4])[0]


class AfdSocket(NtDevice):
    """What a handle opened on \\Device\\Afd refers to: nothing, until it is made a socket"""

    def __init__(self, ql: Qiling) -> None:
        super().__init__('afd')

        self.ql = ql
        self.socket: Optional[Socket] = None

        self.nonblocking = False
        self.pending: List['Request'] = []

        # WSAEventSelect: the event, what it is for, and what happened that it is for and was not asked for yet
        self.select_event = 0
        self.select_mask = 0
        self.event_bits = 0
        self.connect_signaled = False
        self.connect_error: Optional[int] = None
        self.options: dict = {}
        self.receive_timeout = 0

    def close(self) -> None:
        for request in list(self.pending):
            request.cancel()

        if self.socket is not None:
            network_of(self.ql).close(self.socket)

        _afds_of(self.ql).discard(self)

        # what waits for this socket may go on now that it has closed
        retry_pending(self.ql)


def _afds_of(ql: Qiling) -> set:
    afds = getattr(ql.os, 'afd_sockets', None)

    if afds is None:
        afds = ql.os.afd_sockets = set()

    return afds


def network_of(ql: Qiling) -> Network:
    """The made-up network of the process: made when first asked for"""

    network = getattr(ql.os, 'network', None)

    if network is None:
        def addresses() -> list:
            return [adapter.address for adapter in current(ql)[0].adapters]

        network = ql.os.network = Network(addresses)

        # what may leave the emulator, if the profile says so: a run that has such connections waits for the host when nothing else can run
        network.forwarder = Forwarder.parse(ql.os.profile.get('WINE', 'network_allow', fallback=''), ql.log.warning)

        if network.forwarder is not None:
            ql.os.thread_manager.idle_hooks.append(lambda: _wait_for_host(ql, network))

        # the servers that the machine file makes up
        for spec in current(ql)[0].servers:
            kind = {'tcp': SOCK_STREAM, 'udp': SOCK_DGRAM}.get(spec.protocol)
            network.add_server(spec.address, spec.port, StaticServer(spec.greeting, spec.reply, spec.echo), kind)

        network.spend = lambda nanoseconds: setattr(ql.os.thread_manager, 'clock_skew', ql.os.thread_manager.clock_skew + nanoseconds)

    return network


class Request:
    """An ioctl that waits: `step` says whether it can complete now, with (status, information, bytes of the output) or None"""

    def __init__(self, ql: Qiling, afd: AfdSocket, step: Callable[[], Optional[tuple]], event: int, iosb: int, out_buffer: int, out_length: int) -> None:
        self.ql = ql
        self.afd = afd
        self.step = step
        self.event = event
        self.iosb = iosb
        self.out_buffer = out_buffer
        self.out_length = out_length
        self.timer = None

    def finish(self, result: tuple) -> None:
        status, information, data = result

        if self.timer is not None:
            self.ql.os.thread_manager.cancel_timer(self.timer)
            self.timer = None

        if data and self.out_buffer:
            self.ql.mem.write(self.out_buffer, data[:self.out_length])

        set_io_status(self.ql, self.iosb, status, information)
        _set_event(self.ql, self.event, True)

        if self in self.afd.pending:
            self.afd.pending.remove(self)

        self.ql.os.thread_manager.wake_waiters()

    def cancel(self) -> None:
        self.finish((STATUS_CANCELLED, 0, b''))

    def on_timeout(self, status: int, make: Callable[[], tuple]) -> Callable[[], None]:
        """The function that completes the request with `status` and what `make` says, if nothing else has by the time it runs"""

        def expired() -> None:
            self.timer = None

            if self in self.afd.pending:
                self.finish((status, *make()))

        return expired


def _set_event(ql: Qiling, value: int, state: bool) -> None:
    handle = lookup_handle(ql, value) if value else None

    if handle is not None and isinstance(handle.obj, NtEvent):
        handle.obj.state = state


def _wait_for_host(ql: Qiling, network: Network) -> bool:
    """Called when every thread waits: if a forwarded connection may still answer, wait a little for it. Whether something came"""

    if not network.hosted():
        return False

    came = network.wait(1.0)

    if came:
        retry_pending(ql)

    return came


def retry_pending(ql: Qiling) -> None:
    """Something changed in a socket: the requests that waited for it may go on, and the events that were asked for are told"""

    network_of(ql).pump()

    again = True

    while again:
        again = False

        for afd in list(_afds_of(ql)):
            for request in list(afd.pending):
                result = request.step()

                if result is not None:
                    request.finish(result)
                    again = True

    for afd in _afds_of(ql):
        _signal_selected(ql, afd)

    ql.os.thread_manager.wake_waiters()


def _signal_selected(ql: Qiling, afd: AfdSocket) -> None:
    if not afd.select_mask or afd.socket is None:
        return

    ready = _ready_flags(afd) & afd.select_mask

    if ready & ~afd.event_bits:
        afd.event_bits |= ready

        _set_event(ql, afd.select_event, True)


def _ready_flags(afd: AfdSocket) -> int:
    """The AFD_POLL flags that are so for a socket now"""

    sock = afd.socket
    flags = 0

    if sock is None:
        return POLL_HUP

    sock.network.pump()

    if sock.listening:
        return POLL_ACCEPT if sock.backlog else 0

    if sock.stream_type:
        if sock.connected:
            if sock.stream or sock.peer_closed or sock.read_shutdown:
                flags |= POLL_READ

            if sock.peer_closed:
                flags |= POLL_HUP
            elif not sock.write_shutdown:
                flags |= POLL_WRITE

        if afd.connect_signaled:
            flags |= POLL_CONNECT

        if afd.connect_error is not None:
            flags |= POLL_CONNECT_ERR

        return flags

    return (POLL_READ if sock.datagrams else 0) | POLL_WRITE


def _pack_addr_out(address: Tuple[str, int], out_length: int) -> bytes:
    return sockaddr_in(*address)[:out_length]


def _read_wsabufs(ql: Qiling, pointer: int, count: int) -> List[Tuple[int, int]]:
    """(address, length) of the WSABUFs of a 64 bit caller"""

    buffers = []

    for i in range(count):
        length, address = struct.unpack('<I4xQ', bytes(ql.mem.read(pointer + 16 * i, 16)))
        buffers.append((address, length))

    return buffers


def _afd_of(ql: Qiling, args: NtSyscallArgs) -> Optional[AfdSocket]:
    handle = lookup_handle(ql, args[0])

    return handle.obj if handle is not None and isinstance(handle.obj, AfdSocket) else None


def afd_ioctl(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtDeviceIoControlFile on a handle of \\Device\\Afd"""

    event, apc, iosb, code, in_buffer, in_length, out_buffer, out_length = args[1], args[2], args[4], args[5] & 0xffffffff, args[6], args[7] & 0xffffffff, args[8], args[9] & 0xffffffff

    afd = _afd_of(ql, args)

    if afd is None:
        return set_io_status(ql, iosb, STATUS_NOT_IMPLEMENTED)

    if apc:
        ql.log.warning('a socket request with an APC routine is not implemented')

        return set_io_status(ql, iosb, STATUS_NOT_IMPLEMENTED)

    # the event is cleared as the request starts, and set when it is done
    if event and code != IOCTL_AFD_GET_EVENTS:
        _set_event(ql, event, False)

    try:
        outcome = _dispatch(ql, afd, code, bytes(ql.mem.read(in_buffer, in_length)) if in_length and code != IOCTL_AFD_GET_EVENTS else b'', in_buffer, out_buffer, out_length)
    except NetError as error:
        outcome = (NET_ERRORS[error.code], 0, b'')

    if callable(outcome):
        # a request that may wait: `outcome` makes its step, the timeout, and whether a non-blocking socket waits as well
        step, timeout, waits_always = outcome()
        request = Request(ql, afd, step, event, iosb, out_buffer, out_length)

        result = step()

        if result is not None:
            request.finish(result)
            retry_pending(ql)

            return result[0]

        if afd.nonblocking and not waits_always:
            outcome = (STATUS_DEVICE_NOT_READY, 0, b'')
        else:
            afd.pending.append(request)
            set_io_status(ql, iosb, STATUS_PENDING)

            if timeout:
                request.timer = ql.os.thread_manager.add_timer(ql.os.thread_manager.now() + timeout[0], request.on_timeout(*timeout[1:]))

            return STATUS_PENDING

    status, information, data = outcome

    if data and out_buffer:
        ql.mem.write(out_buffer, data[:out_length])

    set_io_status(ql, iosb, status, information)

    if event and code != IOCTL_AFD_GET_EVENTS:
        _set_event(ql, event, True)

    # whatever changed may let another request go on
    retry_pending(ql)

    return status


def _dispatch(ql: Qiling, afd: AfdSocket, code: int, request: bytes, in_buffer: int, out_buffer: int, out_length: int):
    """The status, information and output of a request that completes now, or a function that makes the step of one that may wait"""

    network = network_of(ql)
    sock = afd.socket

    if code == IOCTL_AFD_WINE_CREATE:
        return _create(ql, afd, request)

    if sock is None:
        return (STATUS_INVALID_PARAMETER, 0, b'')

    if code == IOCTL_AFD_BIND:
        address = parse_sockaddr(request[4:])

        if address is None:
            return (STATUS_INVALID_ADDRESS_COMPONENT, 0, b'')

        network.bind(sock, *address)

        return (STATUS_SUCCESS, SOCKADDR_IN_SIZE, _pack_addr_out(sock.local, out_length))

    if code == IOCTL_AFD_LISTEN:
        network.listen(sock, struct.unpack_from('<i', request, 4)[0])

        return (STATUS_SUCCESS, 0, b'')

    if code == IOCTL_AFD_WINE_CONNECT:
        return _connect(ql, afd, request)

    if code == IOCTL_AFD_WINE_ACCEPT:
        return lambda: (lambda: _accept_step(ql, afd, out_buffer), 0, False)

    if code == IOCTL_AFD_WINE_SENDMSG:
        return _send(ql, afd, request)

    if code == IOCTL_AFD_WINE_RECVMSG:
        return _receive(ql, afd, request)

    if code == IOCTL_AFD_WINE_SHUTDOWN:
        network.shutdown(sock, struct.unpack_from('<i', request)[0])

        return (STATUS_SUCCESS, 0, b'')

    if code == IOCTL_AFD_GETSOCKNAME:
        if sock.local is None:
            return (STATUS_INVALID_PARAMETER, 0, b'')

        if out_length < SOCKADDR_IN_SIZE:
            return (STATUS_BUFFER_TOO_SMALL, 0, b'')

        local = sock.local

        if local[0] == '0.0.0.0' and sock.remote is not None:
            local = (network._source_for(sock.remote[0]), local[1])

        return (STATUS_SUCCESS, SOCKADDR_IN_SIZE, sockaddr_in(*local))

    if code == IOCTL_AFD_WINE_GETPEERNAME:
        if sock.remote is None:
            return (STATUS_INVALID_CONNECTION, 0, b'')

        if out_length < SOCKADDR_IN_SIZE:
            return (STATUS_BUFFER_TOO_SMALL, 0, b'')

        return (STATUS_SUCCESS, SOCKADDR_IN_SIZE, sockaddr_in(*sock.remote))

    if code == IOCTL_AFD_WINE_GET_INFO:
        return (STATUS_SUCCESS, 12, struct.pack('<III', sock.family, sock.type, sock.protocol))

    if code == IOCTL_AFD_WINE_FIONBIO:
        afd.nonblocking = bool(struct.unpack_from('<I', request)[0]) if len(request) >= 4 else False

        return (STATUS_SUCCESS, 0, b'')

    if code == IOCTL_AFD_WINE_FIONREAD:
        return (STATUS_SUCCESS, 4, struct.pack('<I', sock.available()))

    if code == IOCTL_AFD_WINE_SIOCATMARK:
        return (STATUS_SUCCESS, 4, struct.pack('<I', 1))

    if code == IOCTL_AFD_POLL:
        return _poll(ql, request, out_length)

    if code == IOCTL_AFD_EVENT_SELECT:
        select_event, mask = struct.unpack_from('<Qi', request)

        afd.select_event, afd.select_mask, afd.event_bits = select_event, mask, 0

        # what is so already is told at once
        if mask:
            _signal_selected(ql, afd)

        return (STATUS_SUCCESS, 0, b'')

    if code == IOCTL_AFD_GET_EVENTS:
        return _get_events(ql, afd, in_buffer)

    if code == IOCTL_AFD_WINE_COMPLETE_ASYNC:
        return (STATUS_SUCCESS, 0, b'')

    if code in GET_OPTIONS or code in SET_OPTIONS:
        return _option(afd, code, request, out_length)

    ql.log.warning(f'socket ioctl {code:#x} is not implemented')

    return (STATUS_NOT_SUPPORTED, 0, b'')


def _create(ql: Qiling, afd: AfdSocket, request: bytes) -> tuple:
    if afd.socket is not None or len(request) < 16:
        return (STATUS_INVALID_PARAMETER, 0, b'')

    family, kind, protocol, _ = struct.unpack('<iiiI', request[:16])

    if kind == 3:
        # a raw socket needs privileges that are not given
        return (STATUS_ACCESS_DENIED, 0, b'')

    afd.socket = network_of(ql).create(family, kind, protocol or (6 if kind == SOCK_STREAM else 17))
    _afds_of(ql).add(afd)

    return (STATUS_SUCCESS, 0, b'')


def _connect(ql: Qiling, afd: AfdSocket, request: bytes) -> tuple:
    length, _ = struct.unpack_from('<ii', request)
    address = parse_sockaddr(request[8:8 + length])

    if address is None:
        return (STATUS_INVALID_ADDRESS_COMPONENT, 0, b'')

    sock = afd.socket

    try:
        network_of(ql).connect(sock, *address)
    except NetError as error:
        if afd.nonblocking:
            # the failure is told through the events, after the call says that it would block
            afd.connect_error = NET_ERRORS[error.code]

            return (STATUS_DEVICE_NOT_READY, 0, b'')

        raise

    afd.connect_signaled = True

    if afd.nonblocking and sock.stream_type:
        return (STATUS_DEVICE_NOT_READY, 0, b'')

    # what is sent with the connection follows the address
    data = request[8 + length:]

    if data:
        network_of(ql).send(sock, data)

    return (STATUS_SUCCESS, 0, b'')


def _accept_step(ql: Qiling, afd: AfdSocket, out_buffer: int) -> Optional[tuple]:
    sock = afd.socket

    if not sock.listening:
        return (STATUS_INVALID_PARAMETER, 0, b'')

    if not sock.backlog:
        return None

    accepted = network_of(ql).accept(sock)

    child = AfdSocket(ql)
    child.socket = accepted
    child.connect_signaled = True
    _afds_of(ql).add(child)

    handle = Handle(obj=child, name='\\Device\\Afd')
    ql.os.handle_manager.append(handle)

    return (STATUS_SUCCESS, 4, struct.pack('<I', handle.id))


def _send(ql: Qiling, afd: AfdSocket, request: bytes) -> tuple:
    addr_ptr, addr_len, _, _, count, buffers_ptr = struct.unpack('<QIIiIQ', request[:32])

    sock = afd.socket
    data = b''.join(bytes(ql.mem.read(address, length)) for address, length in _read_wsabufs(ql, buffers_ptr, count) if length)

    to = None

    if addr_ptr and addr_len:
        to = parse_sockaddr(bytes(ql.mem.read(addr_ptr, addr_len)))

        if to is None:
            return (STATUS_INVALID_ADDRESS_COMPONENT, 0, b'')

    sent = network_of(ql).send(sock, data, to)

    return (STATUS_SUCCESS, sent, b'')


def _receive(ql: Qiling, afd: AfdSocket, request: bytes):
    control_ptr, addr_ptr, addr_len_ptr, flags_ptr, force_async, count, buffers_ptr = struct.unpack('<QQQQiIQ', request[:48])

    flags = ql.mem.read_ptr(flags_ptr, 4) if flags_ptr else 0
    buffers = _read_wsabufs(ql, buffers_ptr, count)
    capacity = sum(length for _, length in buffers)
    timeout = afd.receive_timeout

    def step() -> Optional[tuple]:
        sock = afd.socket
        network = network_of(ql)

        try:
            data, source, truncated = network.receive(sock, capacity, peek=bool(flags & MSG_PEEK))
        except NetError as error:
            if error.code == 'wouldblock':
                return None

            return (NET_ERRORS[error.code], 0, b'')

        # a stream that was asked to fill the buffers waits for them to be full, unless it has ended
        if sock.stream_type and flags & MSG_WAITALL and len(data) < capacity and not (sock.peer_closed or sock.read_shutdown) and not flags & MSG_PEEK:
            sock.stream[0:0] = data

            return None

        offset = 0

        for address, length in buffers:
            chunk = data[offset:offset + length]

            if chunk:
                ql.mem.write(address, chunk)

            offset += len(chunk)

        if addr_ptr and source is not None:
            ql.mem.write(addr_ptr, sockaddr_in(*source))

            if addr_len_ptr:
                ql.mem.write_ptr(addr_len_ptr, SOCKADDR_IN_SIZE, 4)

        return (STATUS_BUFFER_OVERFLOW if truncated else STATUS_SUCCESS, len(data), b'')

    return lambda: (step, (timeout * 1_000_000, STATUS_IO_TIMEOUT, lambda: (0, b'')) if timeout else 0, False)


def _poll(ql: Qiling, request: bytes, out_length: int):
    timeout, count = struct.unpack_from('<qI', request)

    entries = [struct.unpack_from('<Qii', request, POLL_PARAMS_HEADER + POLL_SOCKET_SIZE * i) for i in range(count)]

    def ready() -> Tuple[bool, bytes]:
        found = False
        out = bytearray(request)

        for i, (handle_value, flags, _) in enumerate(entries):
            handle = lookup_handle(ql, handle_value)
            status = 0

            if handle is None or not isinstance(handle.obj, AfdSocket):
                status = POLL_CLOSE
            else:
                status = _ready_flags(handle.obj) & flags

                # told once: the connection is complete, and a failure of it
                if status & POLL_CONNECT:
                    handle.obj.connect_signaled = False

            if status:
                found = True

            struct.pack_into('<Qii', out, POLL_PARAMS_HEADER + POLL_SOCKET_SIZE * i, handle_value, status, 0)

        return found, bytes(out)

    def step() -> Optional[tuple]:
        found, out = ready()

        if found or timeout == 0:
            return (STATUS_SUCCESS if found else STATUS_TIMEOUT, len(out), out)

        return None

    def make() -> tuple:
        # nothing was ready when the time ran out: the same entries, with no event in them
        out = bytearray(request)

        for i, (handle_value, flags, _) in enumerate(entries):
            struct.pack_into('<Qii', out, POLL_PARAMS_HEADER + POLL_SOCKET_SIZE * i, handle_value, 0, 0)

        return len(out), bytes(out)

    wait = (-timeout * 100, STATUS_TIMEOUT, make) if 0 > timeout > -TIMEOUT_INFINITE else 0

    return lambda: (step, wait, True)


def _get_events(ql: Qiling, afd: AfdSocket, event: int) -> tuple:
    # the call gives the event that was selected, which is to be cleared
    if event:
        _set_event(ql, event, False)

    bits = afd.event_bits
    afd.event_bits = 0
    afd.connect_signaled = False

    status = [0] * 13

    if bits & POLL_CONNECT_ERR and afd.connect_error is not None:
        status[8] = afd.connect_error

    return (STATUS_SUCCESS, 56, struct.pack('<i13i', bits, *status))


def _option(afd: AfdSocket, code: int, request: bytes, out_length: int) -> tuple:
    options = afd.options
    sock = afd.socket

    if code in SET_OPTIONS:
        options[code] = bytes(request)

        if code == SO_REUSEADDR_SET and len(request) >= 4:
            sock.reuse = bool(struct.unpack_from('<I', request)[0])

        # the timeout of a receive, in milliseconds, which zero turns off
        if code == SO_RCVTIMEO_SET and len(request) >= 4:
            afd.receive_timeout = struct.unpack_from('<I', request)[0]

        return (STATUS_SUCCESS, 0, b'')

    if code == SO_ACCEPTCONN_GET:
        value = int(sock.listening)
    elif code == SO_ERROR_GET:
        value = 0
    elif code == SO_CONNECT_TIME_GET:
        value = 0 if sock.connected else 0xffffffff
    elif code == SO_REUSEADDR_GET:
        value = int(sock.reuse)
    elif isinstance(options.get(SET_OF.get(code)), bytes):
        kept = options[SET_OF[code]]

        return (STATUS_SUCCESS, min(out_length, len(kept)), kept[:out_length])
    else:
        value = OPTION_DEFAULTS.get(code, 0)

    data = struct.pack('<I', value & 0xffffffff).ljust(out_length, b'\x00')[:out_length]

    return (STATUS_SUCCESS, len(data), data)


def open_afd(ql: Qiling) -> AfdSocket:
    return AfdSocket(ql)


def register(backend: PythonBackend) -> None:
    ntconsole.DEVICE_IOCTLS['afd'] = afd_ioctl
    DEVICE_NAMESPACE['\\device\\afd'] = open_afd
