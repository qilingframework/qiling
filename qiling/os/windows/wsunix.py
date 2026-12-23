#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""The unix half of Wine's ws2_32, as far as names go: the host name and the lookup of a host by name, and that of its dnsapi: the DNS servers and the search list.

Wine's ws2_32 asks its unix library to resolve names, and the emulated machine has none: the name of the computer is that of the
profile, and the names that resolve are the numeric IPv4 addresses, `localhost` and the name of the computer (loopback), as in a
machine with no network. Layouts and codes are those of Wine 10.0 (dlls/ws2_32/ws2_32_private.h). The addresses and names go in the
buffer that the caller gives, which is the hostent that it returns.

The DNS servers are those of the adapters of the machine (`machine.py`), the search list is empty. Not supported: DNS queries, gethostbyaddr, getnameinfo, aliases, IPv6.
"""

import socket
import struct

from typing import Callable, Optional

from qiling import Qiling
from qiling.os.windows.machine import current

# enum ws_unix_funcs
WS_UNIX_GETADDRINFO   = 0
WS_UNIX_GETHOSTBYADDR = 1
WS_UNIX_GETHOSTBYNAME = 2
WS_UNIX_GETHOSTNAME   = 3
WS_UNIX_GETNAMEINFO   = 4

ERROR_INSUFFICIENT_BUFFER = 122
ERROR_MORE_DATA = 234
DNS_ERROR_NO_DNS_SERVERS = 9852
WSAEFAULT = 10014
WSAHOST_NOT_FOUND = 11001
WSAEAFNOSUPPORT = 10047
WSATYPE_NOT_FOUND = 10109

AI_PASSIVE, AI_CANONNAME, AI_NUMERICHOST, AI_NUMERICSERV = 0x1, 0x2, 0x4, 0x8
NI_NUMERICHOST, NI_NAMEREQD, NI_NUMERICSERV = 0x2, 0x4, 0x8

# the services that a name can be given for, and the ports they are
SERVICES = {'ftp': 21, 'ssh': 22, 'telnet': 23, 'smtp': 25, 'domain': 53, 'http': 80, 'pop3': 110, 'ntp': 123, 'imap': 143, 'ldap': 389, 'https': 443,
            'microsoft-ds': 445, 'smtps': 465, 'imaps': 993, 'pop3s': 995}

AF_INET = 2
AF_INET6 = 23

# enum unix_funcs of dnsapi
DNS_UNIX_GET_SEARCHLIST = 0
DNS_UNIX_GET_SERVERLIST = 1

# DNS_ADDR_ARRAY: the counts, tag, family and flags make 32 bytes, and each DNS_ADDR is a socket address of 32 bytes and 8 words of data
DNS_ADDR_ARRAY_HEADER = 32
DNS_ADDR_SIZE = 64

# struct hostent for 64 bit: name, aliases, address type, length, addresses
HOSTENT_FORMAT = '<QQhh4xQ'
HOSTENT_SIZE = 32

LOOPBACK = b'\x7f\x00\x00\x01'

SOCKADDR_SIZE = 16


def gethostname(ql: Qiling, params: int) -> int:
    """struct gethostname_params { char *name; unsigned int size; }"""

    name_ptr, size = struct.unpack('<QI4x', bytes(ql.mem.read(params, 16)))
    name = ql.os.profile.get('SYSTEM', 'computername').encode()

    if len(name) + 1 > size:
        return WSAEFAULT

    ql.mem.write(name_ptr, name + b'\x00')

    return 0


def own_address(ql: Qiling) -> bytes:
    """The address that the machine has for itself: its first adapter's, or the loopback if it has none"""

    adapters = current(ql)[0].adapters

    return socket.inet_aton(adapters[0].address) if adapters else LOOPBACK


def resolve(ql: Qiling, name: str) -> Optional[bytes]:
    """The IPv4 address of a name, or None if the machine does not know it"""

    try:
        return socket.inet_aton(name)
    except OSError:
        pass

    folded = name.casefold().rstrip('.')
    computer = ql.os.profile.get('SYSTEM', 'computername').casefold()

    if folded == 'localhost':
        return LOOPBACK

    if folded == computer:
        return own_address(ql)

    known = current(ql)[0].hosts.get(folded)

    return socket.inet_aton(known) if known else None


def name_of(ql: Qiling, address: bytes) -> Optional[str]:
    """The name that the machine has for an address, if it has one"""

    machine = current(ql)[0]
    text = socket.inet_ntoa(address)

    if address == LOOPBACK:
        return 'localhost'

    if address == own_address(ql):
        return ql.os.profile.get('SYSTEM', 'computername').lower()

    return next((name for name, known in machine.hosts.items() if known == text), None)


def _write_hostent(ql: Qiling, host: int, size_ptr: int, name: str, address: bytes) -> int:
    # the hostent, the (empty) list of aliases, the list of addresses, the address, and the name, in this order
    canonical = name.encode() + b'\x00'
    needed = HOSTENT_SIZE + 8 + 16 + 8 + len(canonical)
    available = ql.mem.read_ptr(size_ptr, 4)

    if available < needed:
        ql.mem.write_ptr(size_ptr, needed, 4)

        return ERROR_INSUFFICIENT_BUFFER

    aliases, addresses = host + HOSTENT_SIZE, host + HOSTENT_SIZE + 8
    address_at, name_at = addresses + 16, addresses + 24

    ql.mem.write(host, struct.pack(HOSTENT_FORMAT, name_at, aliases, AF_INET, 4, addresses))
    ql.mem.write(aliases, struct.pack('<Q', 0))
    ql.mem.write(addresses, struct.pack('<QQ', address_at, 0))
    ql.mem.write(address_at, address)
    ql.mem.write(name_at, canonical)

    return 0


def gethostbyname(ql: Qiling, params: int) -> int:
    """struct gethostbyname_params { const char *name; struct hostent *host; unsigned int *size; }"""

    name_ptr, host, size_ptr = struct.unpack('<QQQ', bytes(ql.mem.read(params, 24)))
    name = ql.mem.string(name_ptr)

    address = resolve(ql, name)

    if address is None:
        return WSAHOST_NOT_FOUND

    return _write_hostent(ql, host, size_ptr, name, address)


def gethostbyaddr(ql: Qiling, params: int) -> int:
    """struct gethostbyaddr_params { const void *addr; int len; int family; struct hostent *host; unsigned int *size; }"""

    addr_ptr, length, family, host, size_ptr = struct.unpack('<QiiQQ', bytes(ql.mem.read(params, 32)))

    if family != AF_INET or length != 4:
        return WSAEAFNOSUPPORT

    address = bytes(ql.mem.read(addr_ptr, 4))
    name = name_of(ql, address)

    if name is None:
        return WSAHOST_NOT_FOUND

    return _write_hostent(ql, host, size_ptr, name, address)


def _port_of(service: Optional[str]) -> Optional[int]:
    """The port that a service says, a number or a name; None if it is neither"""

    if not service:
        return 0

    if service.isdigit():
        return int(service) & 0xffff

    return SERVICES.get(service.casefold())


# struct addrinfo of a 64 bit caller: the flags, family, type and protocol, the length of the address, and the pointers to the name, the address and the next
ADDRINFO_FORMAT = '<iiiiQQQQ'
ADDRINFO_SIZE = 48


def getaddrinfo(ql: Qiling, params: int) -> int:
    """struct getaddrinfo_params { const char *node; const char *service; const struct addrinfo *hints; struct addrinfo *info; unsigned int *size; }"""

    node_ptr, service_ptr, hints_ptr, info, size_ptr = struct.unpack('<QQQQQ', bytes(ql.mem.read(params, 40)))

    node = ql.mem.string(node_ptr) if node_ptr else None
    service = ql.mem.string(service_ptr) if service_ptr else None

    flags, family, kind, protocol = struct.unpack_from('<iiii', bytes(ql.mem.read(hints_ptr, 16))) if hints_ptr else (0, 0, 0, 0)

    if family not in (0, AF_INET):
        return WSAEAFNOSUPPORT

    port = _port_of(service)

    if port is None:
        return WSATYPE_NOT_FOUND

    if node is None:
        address = bytes(4) if flags & AI_PASSIVE else LOOPBACK
    elif flags & AI_NUMERICHOST:
        try:
            address = socket.inet_aton(node)
        except OSError:
            return WSAHOST_NOT_FOUND
    else:
        address = resolve(ql, node)

        if address is None:
            return WSAHOST_NOT_FOUND

    # without a type, a name has an entry for each: streams, datagrams, and raw
    kinds = [(kind, protocol or {1: 6, 2: 17}.get(kind, 0))] if kind else [(1, 6), (2, 17), (3, 0)]

    canonical = (node or '').encode() + b'\x00' if flags & AI_CANONNAME and node else b''
    needed = (ADDRINFO_SIZE + SOCKADDR_SIZE) * len(kinds) + len(canonical)

    if ql.mem.read_ptr(size_ptr, 4) < needed:
        ql.mem.write_ptr(size_ptr, needed, 4)

        return ERROR_INSUFFICIENT_BUFFER

    sockaddrs = info + ADDRINFO_SIZE * len(kinds)
    name_at = sockaddrs + SOCKADDR_SIZE * len(kinds)

    for i, (each_kind, each_protocol) in enumerate(kinds):
        at = info + ADDRINFO_SIZE * i
        following = at + ADDRINFO_SIZE if i + 1 < len(kinds) else 0

        ql.mem.write(at, struct.pack(ADDRINFO_FORMAT, 0, AF_INET, each_kind, each_protocol, SOCKADDR_SIZE, name_at if canonical and i == 0 else 0, sockaddrs + SOCKADDR_SIZE * i, following))
        ql.mem.write(sockaddrs + SOCKADDR_SIZE * i, struct.pack('<H', AF_INET) + struct.pack('>H', port) + address + bytes(8))

    if canonical:
        ql.mem.write(name_at, canonical)

    return 0


def getnameinfo(ql: Qiling, params: int) -> int:
    """struct getnameinfo_params { const struct sockaddr *addr; int addr_len; char *host; DWORD host_len; char *serv; DWORD serv_len; int flags; }"""

    addr_ptr, addr_len, host_ptr, host_len, serv_ptr, serv_len, flags = struct.unpack('<QixxxxQIxxxxQIi', bytes(ql.mem.read(params, 48)))

    if addr_len < SOCKADDR_SIZE or ql.mem.read_ptr(addr_ptr, 2) != AF_INET:
        return WSAEAFNOSUPPORT

    port = struct.unpack('>H', bytes(ql.mem.read(addr_ptr + 2, 2)))[0]
    address = bytes(ql.mem.read(addr_ptr + 4, 4))

    name = None if flags & NI_NUMERICHOST else name_of(ql, address)

    if name is None:
        if flags & NI_NAMEREQD:
            return WSAHOST_NOT_FOUND

        name = socket.inet_ntoa(address)

    service = str(port)

    if not flags & NI_NUMERICSERV:
        service = next((known for known, number in SERVICES.items() if number == port), service)

    for pointer, size, text in ((host_ptr, host_len, name), (serv_ptr, serv_len, service)):
        if pointer and size:
            if len(text) + 1 > size:
                return WSAEFAULT

            ql.mem.write(pointer, text.encode() + b'\x00')

    return 0


def get_searchlist(ql: Qiling, params: int) -> int:
    """struct get_searchlist_params { WCHAR *list; DWORD *len; }: the list is empty, which is a terminator"""

    list_ptr, length_ptr = struct.unpack('<QQ', bytes(ql.mem.read(params, 16)))

    if not list_ptr or ql.mem.read_ptr(length_ptr, 4) < 2:
        ql.mem.write_ptr(length_ptr, 2, 4)

        return ERROR_MORE_DATA if list_ptr else 0

    ql.mem.write(list_ptr, b'\x00\x00')
    ql.mem.write_ptr(length_ptr, 2, 4)

    return 0


def get_serverlist(ql: Qiling, params: int) -> int:
    """struct get_serverlist_params { USHORT family; DNS_ADDR_ARRAY *addrs; DWORD *len; }: the servers of the adapters, once each"""

    family, addrs, length_ptr = struct.unpack('<H6xQQ', bytes(ql.mem.read(params, 24)))

    servers = list(dict.fromkeys(server for adapter in current(ql)[0].adapters for server in adapter.dns))

    # there is no IPv6, and a family that is not one asks how much room the whole list needs
    if family == AF_INET6 or not servers:
        return DNS_ERROR_NO_DNS_SERVERS

    needed = DNS_ADDR_ARRAY_HEADER + DNS_ADDR_SIZE * len(servers)

    if not addrs or ql.mem.read_ptr(length_ptr, 4) < needed:
        ql.mem.write_ptr(length_ptr, needed, 4)

        return ERROR_MORE_DATA if addrs else 0

    ql.mem.write_ptr(length_ptr, needed, 4)

    data = bytearray(needed)
    struct.pack_into('<III', data, 0, len(servers), len(servers), 0)

    for i, server in enumerate(servers):
        at = DNS_ADDR_ARRAY_HEADER + DNS_ADDR_SIZE * i
        data[at:at + 8] = struct.pack('<H2x', AF_INET) + socket.inet_aton(server)
        struct.pack_into('<I', data, at + 32, 16)      # the size of the socket address

    ql.mem.write(addrs, bytes(data))

    return 0


# the functions of each library by the code of the call
WS2_32: dict[int, Callable[[Qiling, int], int]] = {
    WS_UNIX_GETADDRINFO   : getaddrinfo,
    WS_UNIX_GETHOSTBYADDR : gethostbyaddr,
    WS_UNIX_GETHOSTBYNAME : gethostbyname,
    WS_UNIX_GETHOSTNAME   : gethostname,
    WS_UNIX_GETNAMEINFO   : getnameinfo
}

DNSAPI: dict[int, Callable[[Qiling, int], int]] = {
    DNS_UNIX_GET_SEARCHLIST : get_searchlist,
    DNS_UNIX_GET_SERVERLIST : get_serverlist
}
