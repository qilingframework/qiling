#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""The unix half of Wine's ws2_32, as far as names go: the host name and the lookup of a host by name.

Wine's ws2_32 asks its unix library to resolve names, and the emulated machine has none: the name of the computer is that of the
profile, and the names that resolve are the numeric IPv4 addresses, `localhost` and the name of the computer (loopback), as in a
machine with no network. Layouts and codes are those of Wine 10.0 (dlls/ws2_32/ws2_32_private.h). The addresses and names go in the
buffer that the caller gives, which is the hostent that it returns.

Not supported: getaddrinfo, gethostbyaddr, getnameinfo, aliases, IPv6.
"""

import socket
import struct

from typing import Callable

from qiling import Qiling

# enum ws_unix_funcs
WS_UNIX_GETHOSTBYNAME = 2
WS_UNIX_GETHOSTNAME   = 3

ERROR_INSUFFICIENT_BUFFER = 122
WSAEFAULT = 10014
WSAHOST_NOT_FOUND = 11001

AF_INET = 2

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


# the functions of each library by the code of the call
WS2_32: dict[int, Callable[[Qiling, int], int]] = {
    WS_UNIX_GETHOSTBYNAME : gethostbyname,
    WS_UNIX_GETHOSTNAME   : gethostname
}
