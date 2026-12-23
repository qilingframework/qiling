#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""The unix half of Wine's ws2_32, as far as names go: the host name and the lookup of a host by name, and that of its dnsapi: the DNS servers and the search list.

Wine's ws2_32 asks its unix library to resolve names, and the emulated machine has none: the name of the computer is that of the
profile, and the names that resolve are the numeric IPv4 addresses, `localhost` and the name of the computer (loopback), as in a
machine with no network. Layouts and codes are those of Wine 10.0 (dlls/ws2_32/ws2_32_private.h). The addresses and names go in the
buffer that the caller gives, which is the hostent that it returns.

The DNS servers are those of the adapters of the machine (`machine.py`), the search list is empty. Not supported: DNS queries, getaddrinfo, gethostbyaddr, getnameinfo, aliases, IPv6.
"""

import socket
import struct

from typing import Callable

from qiling import Qiling
from qiling.os.windows.machine import current

# enum ws_unix_funcs
WS_UNIX_GETHOSTBYNAME = 2
WS_UNIX_GETHOSTNAME   = 3

ERROR_INSUFFICIENT_BUFFER = 122
ERROR_MORE_DATA = 234
DNS_ERROR_NO_DNS_SERVERS = 9852
WSAEFAULT = 10014
WSAHOST_NOT_FOUND = 11001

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


def gethostname(ql: Qiling, params: int) -> int:
    """struct gethostname_params { char *name; unsigned int size; }"""

    name_ptr, size = struct.unpack('<QI4x', bytes(ql.mem.read(params, 16)))
    name = ql.os.profile.get('SYSTEM', 'computername').encode()

    if len(name) + 1 > size:
        return WSAEFAULT

    ql.mem.write(name_ptr, name + b'\x00')

    return 0


def gethostbyname(ql: Qiling, params: int) -> int:
    """struct gethostbyname_params { const char *name; struct hostent *host; unsigned int *size; }"""

    name_ptr, host, size_ptr = struct.unpack('<QQQ', bytes(ql.mem.read(params, 24)))
    name = ql.mem.string(name_ptr)

    try:
        address = socket.inet_aton(name)
    except OSError:
        local = {'localhost', ql.os.profile.get('SYSTEM', 'computername').casefold()}

        if name.casefold() not in local:
            return WSAHOST_NOT_FOUND

        address = LOOPBACK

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
    WS_UNIX_GETHOSTBYNAME : gethostbyname,
    WS_UNIX_GETHOSTNAME   : gethostname
}

DNSAPI: dict[int, Callable[[Qiling, int], int]] = {
    DNS_UNIX_GET_SEARCHLIST : get_searchlist,
    DNS_UNIX_GET_SERVERLIST : get_serverlist
}
