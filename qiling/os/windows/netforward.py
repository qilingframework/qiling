#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""Connections of a Wine-mode process that really leave the emulator, for the destinations that the profile allows and no others.

This is the one place where an emulated program reaches the network of the host, so it is small and it denies by default: with no rule nothing is
forwarded, and the sockets of the process only see the made-up network of `vnet.py`. The rules are the `network_allow` of the `[WINE]` section of the profile,
a comma separated list of

    [tcp:|udp:]address[/prefix][:port]

for example `tcp:203.0.113.7:80`, `udp:198.51.100.0/24:53` or `10.0.0.5` (both protocols, any port). A connection (or a datagram) to an address and a port that a
rule allows is made by the host, and what comes back is given to the program; every one that is made is logged as a warning, with where it goes. Destinations
are addresses, not names: a program resolves names with the `hosts` of the machine file, never with the host's resolver. The destination may be the host
itself (127.0.0.1), which is how a program is pointed at a service of the host that stands in for the destination.

A rule that allows everything (`0.0.0.0/0`) is accepted, since it is what a user who wants the real network has to say; it has to be written out.
"""

import ipaddress
import re
import select
import socket

from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from qiling.exception import QlErrorBase

CONNECT_TIMEOUT = 5.0

RULE = re.compile(r'^(?:(?P<protocol>tcp|udp):)?(?P<network>\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)(?::(?P<port>\d{1,5}))?$')


@dataclass(frozen=True)
class Rule:
    protocol: Optional[str]         # tcp, udp, or either
    network: ipaddress.IPv4Network
    port: Optional[int]             # any

    def allows(self, address: str, port: int, protocol: str) -> bool:
        return (self.protocol in (None, protocol) and (self.port in (None, port)) and ipaddress.IPv4Address(address) in self.network)


class Forwarder:
    def __init__(self, rules: List[Rule], warn: Callable[[str], None] = lambda message: None) -> None:
        self.rules = rules
        self.warn = warn

    @classmethod
    def parse(cls, text: str, warn: Callable[[str], None] = lambda message: None) -> Optional['Forwarder']:
        """The forwarder that the text of a profile says, or None if it allows nothing; an entry that is not valid is an error"""

        rules = []

        for entry in (part.strip() for part in text.split(',')):
            if not entry:
                continue

            found = RULE.match(entry)

            if found is None:
                raise QlErrorBase(f'network_allow: {entry!r} is not [tcp:|udp:]address[/prefix][:port]')

            try:
                network = ipaddress.IPv4Network(found['network'], strict=False)
            except ValueError as e:
                raise QlErrorBase(f'network_allow: {entry!r}: {e}') from e

            port = int(found['port']) if found['port'] else None

            if port is not None and not 0 < port < 65536:
                raise QlErrorBase(f'network_allow: {entry!r}: the port has to be from 1 to 65535')

            rules.append(Rule(found['protocol'], network, port))

        return cls(rules, warn) if rules else None

    def allows(self, address: str, port: int, protocol: str) -> bool:
        return any(rule.allows(address, port, protocol) for rule in self.rules)

    def open_stream(self, address: str, port: int) -> socket.socket:
        """Connect to an allowed destination; raises OSError, which the caller says in terms of the emulated network"""

        self.warn(f'forwarding a connection of the emulated program to {address}:{port} (tcp)')

        host = socket.create_connection((address, port), timeout=CONNECT_TIMEOUT)
        host.settimeout(0)

        return host

    def open_datagram(self) -> socket.socket:
        host = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        host.settimeout(0)

        return host

    def send_datagram(self, host: socket.socket, data: bytes, address: str, port: int) -> None:
        self.warn(f'forwarding a datagram of the emulated program to {address}:{port} (udp)')

        host.sendto(data, (address, port))


def readable(sockets: List[socket.socket], timeout: float) -> List[socket.socket]:
    """The sockets of the host that have something to read, waiting for up to `timeout` seconds"""

    if not sockets:
        return []

    return select.select(sockets, [], [], timeout)[0]


def error_code(error: OSError) -> str:
    """What a failure of the host's socket is for the emulated network"""

    if isinstance(error, ConnectionRefusedError):
        return 'refused'

    if isinstance(error, (socket.timeout, TimeoutError)):
        return 'timeout'

    if isinstance(error, (ConnectionResetError, BrokenPipeError, ConnectionAbortedError)):
        return 'reset'

    return 'unreachable'
