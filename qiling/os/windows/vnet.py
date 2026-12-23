#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""A network that exists only inside the emulator, for the sockets of a Wine-mode process.

Nothing here touches the network of the host. The sockets of a process can talk to each other (a server thread and a client thread of the
emulated program), over the loopback addresses (127.0.0.0/8) and over the addresses of the adapters of the machine (`machine.py`); and they can
talk to servers that are made up (`Network.add_server`): a Python object that plays the other end of a connection, for a program that expects
some service to be there. A connection to any other address is not answered: it ends, after the time that Windows would have spent trying (which is
taken from the clock of the emulator, not waited for), as one that timed out. A datagram to such an address is dropped.

What happens is kept in `events`, so that a run says what the program tried to reach and what it sent, whether or not anything answered.

The sockets are TCP-like streams and UDP-like datagrams of IPv4. Not supported: IPv6, raw sockets, out of band data, and anything about the
timing or the loss of a network: a stream delivers every byte, at once and in order.
"""

import ipaddress

from collections import deque
from typing import Callable, Deque, Dict, List, Optional, Tuple, Union

from qiling.os.windows import netforward

AF_INET = 2
SOCK_STREAM, SOCK_DGRAM = 1, 2

# what Windows spends on trying to reach a host that does not answer (the retransmissions of a SYN), in nanoseconds on the virtual clock
CONNECT_TIMEOUT_NS = 21_000_000_000

EPHEMERAL_FIRST, EPHEMERAL_LAST = 49152, 65535

Address = Tuple[str, int]


class NetError(Exception):
    """A request that fails: `code` is one of 'refused', 'unreachable', 'timeout', 'addrinuse', 'addrnotavail', 'notconn', 'isconn', 'inval', 'shutdown',
    'reset', 'wouldblock', 'notsupported'"""

    def __init__(self, code: str) -> None:
        super().__init__(code)

        self.code = code


class Connection:
    """What a made-up server holds of one connection: where the client is, and how to speak to it"""

    def __init__(self, sock: 'Socket', remote: Address) -> None:
        self.socket = sock
        self.remote = remote
        self.state: dict = {}

    def reply(self, data: bytes) -> None:
        """Send data to the client"""

        self.socket.receive(bytes(data))

    def close(self) -> None:
        """Close the connection from the server's side"""

        self.socket.peer_closed = True


class Server:
    """A made-up server. Subclass it, or give `Network.add_server` a function from what the client sent to what the server answers.

    `connected` runs when a client connects (it may speak first), `received` for each piece of data (its result, if any, is the answer), and
    `closed` when the client closes. For a datagram socket `received` runs for each datagram, and `connected` and `closed` do not.
    """

    def connected(self, connection: Connection) -> Optional[bytes]:
        return None

    def received(self, connection: Connection, data: bytes) -> Optional[bytes]:
        return None

    def closed(self, connection: Connection) -> None:
        pass


class StaticServer(Server):
    """A server that says what it was told to: a greeting when a client connects, a fixed reply to everything that is sent (or, with `echo`, the same
    data back). It is what the `servers` of a machine file make."""

    def __init__(self, greeting: bytes = b'', reply: bytes = b'', echo: bool = False) -> None:
        self.greeting = greeting
        self.reply = reply
        self.echo = echo

    def connected(self, connection: Connection) -> Optional[bytes]:
        return self.greeting or None

    def received(self, connection: Connection, data: bytes) -> Optional[bytes]:
        return data if self.echo else (self.reply or None)


class _FunctionServer(Server):
    def __init__(self, function: Callable[[bytes], Optional[bytes]]) -> None:
        self.function = function

    def received(self, connection: Connection, data: bytes) -> Optional[bytes]:
        return self.function(data)


class Socket:
    def __init__(self, network: 'Network', family: int, kind: int, protocol: int) -> None:
        self.network = network
        self.family = family
        self.type = kind
        self.protocol = protocol

        self.local: Optional[Address] = None
        self.remote: Optional[Address] = None
        self.listening = False
        self.backlog: Deque['Socket'] = deque()
        self.backlog_limit = 0
        self.connected = False
        self.closed = False

        # what arrived and was not read: bytes of a stream, or (data, source) of a datagram
        self.stream = bytearray()
        self.datagrams: Deque[Tuple[bytes, Address]] = deque()

        self.peer: Optional['Socket'] = None
        self.peer_closed = False
        self.connection: Optional[Connection] = None
        self.server: Optional[Server] = None

        self.read_shutdown = False
        self.write_shutdown = False
        self.reuse = False
        self.error: Optional[str] = None

        self.options: Dict[Tuple[str, int], bytes] = {}

        # the socket of the host that a forwarded connection (or datagram socket) is made with, and what a forwarder said
        self.host = None

    @property
    def stream_type(self) -> bool:
        return self.type == SOCK_STREAM

    def receive(self, data: bytes, source: Optional[Address] = None) -> None:
        if not data or self.read_shutdown:
            return

        if self.stream_type:
            self.stream += data
        else:
            self.datagrams.append((data, source or ('0.0.0.0', 0)))

    def readable(self) -> bool:
        """Whether a read, or an accept, would not wait"""

        if self.listening:
            return bool(self.backlog)

        return bool(self.stream) or bool(self.datagrams) or self.peer_closed or self.read_shutdown

    def writable(self) -> bool:
        return (self.connected and not self.write_shutdown and not self.peer_closed) or not self.stream_type

    def available(self) -> int:
        """The bytes that a read finds now: all of a stream, the first datagram of a datagram socket"""

        return len(self.stream) if self.stream_type else (len(self.datagrams[0][0]) if self.datagrams else 0)


class Network:
    def __init__(self, local_addresses: Callable[[], List[str]] = lambda: []) -> None:
        # the addresses of the machine besides the loopback ones, asked for when needed since the machine may change
        self.local_addresses = local_addresses

        self.servers: Dict[Tuple[str, int, int], Server] = {}
        self.sockets: List[Socket] = []
        self.events: List[dict] = []
        self.next_port = EPHEMERAL_FIRST

        # a function that is told of the time that a request spends without being answered, in nanoseconds
        self.spend: Callable[[int], None] = lambda nanoseconds: None

        # what may leave the emulator, if anything (netforward.py)
        self.forwarder = None

    # --- what is reachable

    def is_local(self, address: str) -> bool:
        """Whether the address is the machine's own: loopback, one of its adapters, or the wildcard"""

        ip = ipaddress.IPv4Address(address)

        return ip.is_loopback or ip.is_unspecified or address in self.local_addresses()

    def add_server(self, address: str, port: int, server: Union[Server, Callable[[bytes], Optional[bytes]]], kind: Optional[int] = None) -> Server:
        """Make a server answer connections and datagrams (or only one of them, if `kind` is SOCK_STREAM or SOCK_DGRAM) to an address and port.
        The address may be '0.0.0.0' for every address"""

        if not isinstance(server, Server):
            server = _FunctionServer(server)

        for each in ((SOCK_STREAM, SOCK_DGRAM) if kind is None else (kind,)):
            self.servers[address, port, each] = server

        return server

    def remove_server(self, address: str, port: int, kind: Optional[int] = None) -> None:
        for each in ((SOCK_STREAM, SOCK_DGRAM) if kind is None else (kind,)):
            self.servers.pop((address, port, each), None)

    def _server_for(self, address: str, port: int, kind: int) -> Optional[Server]:
        return self.servers.get((address, port, kind)) or self.servers.get(('0.0.0.0', port, kind))

    def record(self, **event) -> None:
        self.events.append(event)

    # --- sockets

    def create(self, family: int, kind: int, protocol: int) -> Socket:
        if family != AF_INET:
            raise NetError('notsupported')

        if kind not in (SOCK_STREAM, SOCK_DGRAM):
            raise NetError('notsupported')

        sock = Socket(self, family, kind, protocol)
        self.sockets.append(sock)

        return sock

    def _free_port(self, address: str, kind: int) -> int:
        for _ in range(EPHEMERAL_LAST - EPHEMERAL_FIRST + 1):
            port = self.next_port
            self.next_port = EPHEMERAL_FIRST if port >= EPHEMERAL_LAST else port + 1

            if not self._in_use(address, port, kind, None):
                return port

        raise NetError('addrinuse')

    def _in_use(self, address: str, port: int, kind: int, ignoring: Optional[Socket]) -> bool:
        for sock in self.sockets:
            if sock is ignoring or sock.closed or sock.local is None or sock.type != kind or sock.local[1] != port:
                continue

            if address in ('0.0.0.0', sock.local[0]) or sock.local[0] == '0.0.0.0':
                return True

        return False

    def bind(self, sock: Socket, address: str, port: int) -> None:
        if sock.local is not None:
            raise NetError('inval')

        if not self.is_local(address):
            raise NetError('addrnotavail')

        if port and not sock.reuse and self._in_use(address, port, sock.type, sock):
            raise NetError('addrinuse')

        sock.local = (address, port or self._free_port(address, sock.type))

    def listen(self, sock: Socket, backlog: int) -> None:
        if not sock.stream_type:
            raise NetError('notsupported')

        if sock.local is None:
            self.bind(sock, '0.0.0.0', 0)

        if sock.connected:
            raise NetError('isconn')

        sock.listening = True
        sock.backlog_limit = max(1, min(backlog, 200))

    def _listener_for(self, address: str, port: int) -> Optional[Socket]:
        for sock in self.sockets:
            if sock.listening and not sock.closed and sock.local[1] == port and sock.local[0] in ('0.0.0.0', address):
                return sock

        return None

    def connect(self, sock: Socket, address: str, port: int) -> None:
        """Connect a socket to an address, at once: it works, or raises what went wrong (a host that does not answer takes the time of the retries)"""

        ip = ipaddress.IPv4Address(address)

        if sock.connected or sock.listening:
            raise NetError('isconn')

        if ip.is_unspecified:
            address = '127.0.0.1'

        if sock.local is None:
            self.bind(sock, '0.0.0.0', 0)

        if sock.local[0] == '0.0.0.0':
            sock.local = ('127.0.0.1' if ipaddress.IPv4Address(address).is_loopback else self._source_for(address), sock.local[1])

        self.record(kind='connect' if sock.stream_type else 'datagram-peer', address=address, port=port, protocol='tcp' if sock.stream_type else 'udp')

        if not sock.stream_type:
            # a datagram socket only remembers where to send
            sock.remote = (address, port)
            sock.connected = True

            return

        listener = self._listener_for(address, port) if self.is_local(address) else None
        server = self._server_for(address, port, SOCK_STREAM)

        if listener is not None:
            if len(listener.backlog) >= listener.backlog_limit:
                raise NetError('refused')

            accepted = Socket(self, AF_INET, SOCK_STREAM, listener.protocol)
            accepted.local = (address, port)
            accepted.remote = sock.local
            accepted.connected = True
            accepted.peer = sock
            sock.peer = accepted
            self.sockets.append(accepted)
            listener.backlog.append(accepted)

        elif server is not None:
            sock.server = server
            sock.connection = Connection(sock, (address, port))

            greeting = server.connected(sock.connection)

            if greeting:
                sock.receive(greeting)

        elif self.forwarder is not None and self.forwarder.allows(address, port, 'tcp'):
            try:
                sock.host = self.forwarder.open_stream(address, port)
            except OSError as error:
                raise NetError(netforward.error_code(error)) from None

            self.events[-1]['forwarded'] = True

        elif self.is_local(address):
            # the machine is there and nobody listens
            raise NetError('refused')

        else:
            # nobody answers: the retries are spent on the clock
            self.spend(CONNECT_TIMEOUT_NS)

            raise NetError('timeout')

        sock.remote = (address, port)
        sock.connected = True

    def _source_for(self, address: str) -> str:
        """The address of the machine that a connection to `address` leaves from: the first adapter, or the loopback if there is none"""

        addresses = self.local_addresses()

        return addresses[0] if addresses else '127.0.0.1'

    def accept(self, listener: Socket) -> Socket:
        if not listener.listening:
            raise NetError('inval')

        if not listener.backlog:
            raise NetError('wouldblock')

        return listener.backlog.popleft()

    def send(self, sock: Socket, data: bytes, to: Optional[Address] = None) -> int:
        if sock.write_shutdown:
            raise NetError('shutdown')

        if sock.stream_type:
            if not sock.connected:
                raise NetError('notconn')

            self.record(kind='send', address=sock.remote[0], port=sock.remote[1], protocol='tcp', data=bytes(data))

            if sock.host is not None:
                try:
                    sock.host.settimeout(netforward.CONNECT_TIMEOUT)
                    sock.host.sendall(data)
                    sock.host.settimeout(0)
                except OSError as error:
                    raise NetError(netforward.error_code(error)) from None

            elif sock.peer is not None:
                if sock.peer.closed or sock.peer.read_shutdown:
                    raise NetError('reset')

                sock.peer.receive(data)

            elif sock.server is not None:
                answer = sock.server.received(sock.connection, bytes(data))

                if answer:
                    sock.receive(answer)

            return len(data)

        return self._send_datagram(sock, bytes(data), to or sock.remote)

    def _send_datagram(self, sock: Socket, data: bytes, to: Optional[Address]) -> int:
        if to is None:
            raise NetError('notconn')

        if sock.local is None:
            self.bind(sock, '0.0.0.0', 0)

        address, port = to
        source = (self._source_for(address) if sock.local[0] == '0.0.0.0' else sock.local[0], sock.local[1])

        if ipaddress.IPv4Address(address).is_loopback:
            source = ('127.0.0.1', sock.local[1])

        self.record(kind='send', address=address, port=port, protocol='udp', data=data)

        target = next((other for other in self.sockets if not other.closed and not other.stream_type and other.local is not None and other.local[1] == port
                       and other is not sock and self.is_local(address) and other.local[0] in ('0.0.0.0', address, '127.0.0.1' if address == '0.0.0.0' else address)), None)

        if target is not None:
            target.receive(data, source)
        else:
            server = self._server_for(address, port, SOCK_DGRAM)

            if server is None and self.forwarder is not None and self.forwarder.allows(address, port, 'udp'):
                try:
                    if sock.host is None:
                        sock.host = self.forwarder.open_datagram()

                    self.forwarder.send_datagram(sock.host, data, address, port)
                except OSError as error:
                    raise NetError(netforward.error_code(error)) from None

                self.events[-1]['forwarded'] = True

            elif server is not None:
                connection = Connection(sock, (address, port))
                answer = server.received(connection, data)

                if answer:
                    sock.receive(answer, (address, port))

        # a datagram that nobody answers is lost, as it would be
        return len(data)

    def receive(self, sock: Socket, size: int, peek: bool = False) -> Tuple[bytes, Optional[Address], bool]:
        """(data, source, truncated) of a read of up to `size` bytes; raises 'wouldblock' if there is nothing to read yet. An empty result of a stream is the end"""

        self.pump()

        if sock.stream_type:
            if not sock.connected:
                raise NetError('notconn')

            if sock.stream:
                data = bytes(sock.stream[:size])

                if not peek:
                    del sock.stream[:size]

                return data, sock.remote, False

            if sock.peer_closed or sock.read_shutdown:
                return b'', sock.remote, False

            if sock.error:
                raise NetError(sock.error)

            raise NetError('wouldblock')

        if sock.datagrams:
            data, source = sock.datagrams[0]

            if not peek:
                sock.datagrams.popleft()

            return data[:size], source, len(data) > size

        if sock.read_shutdown:
            return b'', None, False

        raise NetError('wouldblock')

    # --- what the host answers, for the connections that were forwarded

    def hosted(self) -> List[Socket]:
        return [sock for sock in self.sockets if sock.host is not None and not sock.closed]

    def pump(self) -> bool:
        """Take what the host's sockets have to give, without waiting: whether anything came"""

        progress = False

        for sock in self.hosted():
            progress |= self._take(sock)

        return progress

    def wait(self, timeout: float) -> bool:
        """Wait up to `timeout` seconds of real time for the host's sockets to have something, and take it: whether anything came"""

        hosted = self.hosted()
        ready = netforward.readable([sock.host for sock in hosted], timeout)

        return any([self._take(sock) for sock in hosted if sock.host in ready])

    def _take(self, sock: Socket) -> bool:
        try:
            if sock.stream_type:
                data = sock.host.recv(65536)

                if not data:
                    # the host closed: the end of the stream, once
                    sock.host.close()
                    sock.host = None
                    sock.peer_closed = True

                    return True

                sock.receive(data)

                return True

            data, source = sock.host.recvfrom(65536)
            sock.receive(data, source)

            return True
        except BlockingIOError:
            return False
        except OSError as error:
            sock.error = netforward.error_code(error)
            sock.peer_closed = sock.stream_type

            return True

    def shutdown(self, sock: Socket, how: int) -> None:
        """how: 0 receive, 1 send, 2 both"""

        if sock.stream_type and not sock.connected:
            raise NetError('notconn')

        if how in (0, 2):
            sock.read_shutdown = True

        if how in (1, 2):
            sock.write_shutdown = True

            if sock.peer is not None:
                sock.peer.peer_closed = True

    def close(self, sock: Socket) -> None:
        if sock.closed:
            return

        sock.closed = True

        if sock.peer is not None:
            sock.peer.peer_closed = True

        if sock.server is not None and sock.connection is not None:
            sock.server.closed(sock.connection)

        if sock.host is not None:
            sock.host.close()
            sock.host = None

        # what waited to be accepted is closed, as the connections were reset
        while sock.backlog:
            self.close(sock.backlog.popleft())

        if sock in self.sockets:
            self.sockets.remove(sock)
