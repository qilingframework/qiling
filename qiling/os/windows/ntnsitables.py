#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""The tables of the network store interface (\\\\.\\Nsi) that say which network adapters, addresses and routes the machine has: what
`GetAdaptersAddresses`, `GetAdaptersInfo`, `GetIpAddrTable` and the programs on top of them (`ipconfig`) ask.

On Wine the unix half of the nsiproxy driver fills them from the host (getifaddrs, /proc/net/route). Here they are made from the adapters of
the machine file (`machine.py`) and a loopback adapter, so that the answer does not depend on the host, and no host address leaks in. Layouts are
those of Wine 10.0 (include/wine/nsi.h, dlls/nsiproxy.sys/{device,ndis,ip}.c).

Supported: the interface table of NDIS (all the data, one entry, and the parameters that iphlpapi asks one by one), the table that converts an
interface index to its LUID, and for IPv4 the compartment, the unicast addresses, the routes, and the statistics, which are zero. Not supported:
IPv6 (it has no addresses, and the tables answer that), neighbours, TCP and UDP tables (netstat).
"""

import struct
import uuid

from dataclasses import dataclass, field
from typing import Optional

from qiling.os.windows.const import STATUS_BUFFER_OVERFLOW, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS

IOCTL_ENUMERATE_ALL = 0x12 << 16 | 0x400 << 2
IOCTL_GET_ALL_PARAMETERS = 0x12 << 16 | 0x401 << 2
IOCTL_GET_PARAMETER = 0x12 << 16 | 0x402 << 2

STATUS_NOT_SUPPORTED = 0xC00000BB

# the GUIDs of the modules of the network store (NPI_MS_*_MODULEID), as they are in memory
MODULE_NDIS = uuid.UUID('eb004a11-9b1a-11d4-9123-0050047759bc').bytes_le
MODULE_IPV4 = uuid.UUID('eb004a00-9b1a-11d4-9123-0050047759bc').bytes_le
MODULE_IPV6 = uuid.UUID('eb004a01-9b1a-11d4-9123-0050047759bc').bytes_le

NDIS_IFINFO_TABLE, NDIS_INDEX_LUID_TABLE = 0, 2
IP_COMPARTMENT_TABLE, IP_ICMPSTATS_TABLE, IP_IPSTATS_TABLE, IP_UNICAST_TABLE, IP_NEIGHBOUR_TABLE, IP_FORWARD_TABLE = 2, 3, 6, 10, 11, 16

PARAM_RW, PARAM_DYNAMIC, PARAM_STATIC = 0, 1, 2

IF_TYPE_ETHERNET, IF_TYPE_LOOPBACK = 6, 24

# sizes of what a table has per entry: key, read-write, dynamic and static
NDIS_SIZES = (8, 1092, 216, 600)
UNICAST_SIZES = (16, 28, 8, 8)
FORWARD_SIZES = (48, 32, 20, 8)

HEADER_ENUMERATE = 56       # struct nsiproxy_enumerate_all, which is the whole input
DEFAULT_TTL = 128


def _luid(index: int, kind: int) -> bytes:
    # NET_LUID: 24 reserved bits, the 24 bits of the index, and the type in 16 bits
    return struct.pack('<Q', index << 24 | kind << 48)


def _counted(text: str) -> bytes:
    """IF_COUNTED_STRING: the length in bytes, and room for 256 characters and the end"""

    data = text.encode('utf-16le')[:512]

    return struct.pack('<H', len(data)) + data.ljust(514, b'\x00')


def _physical(mac: bytes) -> bytes:
    """IF_PHYSICAL_ADDRESS: the length and room for 32 bytes"""

    return struct.pack('<H', len(mac)) + mac.ljust(32, b'\x00')


@dataclass
class Interface:
    index: int
    kind: int
    name: str
    description: str
    mac: bytes
    guid: bytes
    speed: int
    addresses: list = field(default_factory=list)        # (address, prefix) of IPv4
    gateway: Optional[bytes] = None
    metric: int = 25
    dhcp: bool = False

    @property
    def luid(self) -> bytes:
        return _luid(self.index, self.kind)


def interfaces(machine) -> list:
    """The interfaces of the machine: the loopback, and then its adapters, numbered from 1"""

    found = [Interface(1, IF_TYPE_LOOPBACK, 'Loopback Pseudo-Interface 1', 'Software Loopback Interface 1', b'', uuid.uuid5(uuid.NAMESPACE_DNS, 'loopback.qiling').bytes_le,
                       1_073_741_824, [(bytes([127, 0, 0, 1]), 8)], None, 75)]

    for adapter in machine.adapters:
        mac = bytes(int(part, 16) for part in adapter.mac.split(':'))
        address = bytes(int(part) for part in adapter.address.split('.'))
        gateway = bytes(int(part) for part in adapter.gateway.split('.')) if adapter.gateway else None

        found.append(Interface(len(found) + 1, IF_TYPE_ETHERNET, adapter.name, adapter.description, mac, uuid.uuid5(uuid.NAMESPACE_DNS, f'{adapter.name}.qiling').bytes_le,
                               adapter.speed_mbps * 1_000_000, [(address, adapter.prefix)], gateway, dhcp=adapter.dhcp))

    return found


def _ifinfo(interface: Interface) -> tuple:
    rw = bytes(16) + struct.pack('<I', 1) + _counted(interface.name) + _physical(interface.mac) + bytes(2) + _counted('') + bytes(4)

    # up, connected, the largest packet, the speed, and the counters, which are zero
    dynamic = struct.pack('<5I4xQQ', 1, 0, 1, 0, 65536 if interface.kind == IF_TYPE_LOOPBACK else 1500, interface.speed, interface.speed) + bytes(8 * 22)

    present = interface.kind != IF_TYPE_LOOPBACK
    static = struct.pack('<I', interface.index) + _counted(interface.description) + struct.pack('<IIII', interface.kind, 1 if not present else 2, 0, 1) + interface.guid + \
        struct.pack('<H', int(present)) + _physical(interface.mac) + struct.pack('<III', int(present), 0, 0)

    assert (len(rw), len(dynamic), len(static)) == NDIS_SIZES[1:], (len(rw), len(dynamic), len(static))

    return interface.luid, rw, dynamic, static


def _ipv4_key(interface: Interface, address: bytes) -> bytes:
    return interface.luid + address + bytes(4)


def _unicast(interface: Interface, address: bytes, prefix: int) -> tuple:
    # the lifetimes of an address that a DHCP server gave end, and the origin of the prefix and of the suffix say who gave it: manual is 1, DHCP is 3
    given = interface.dhcp
    rw = struct.pack('<7I', 86400 if given else 0xffffffff, 86400 if given else 0xffffffff, 3 if given else 1, 3 if given else 1, prefix, 0, 0)

    return _ipv4_key(interface, address), rw, struct.pack('<II', 0, 4), struct.pack('<Q', 0)


def _routes(machine) -> list:
    """(prefix, length, next hop, interface, metric) of the IPv4 routes: the default one, the network of each adapter, and its own address"""

    routes = []

    for interface in interfaces(machine):
        for address, prefix in interface.addresses:
            mask = (0xffffffff << (32 - prefix)) & 0xffffffff
            network = (int.from_bytes(address, 'big') & mask).to_bytes(4, 'big')
            metric = interface.metric + (256 if interface.kind == IF_TYPE_LOOPBACK else 0)

            routes.append((network, prefix, bytes(4), interface, metric))
            routes.append((address, 32, bytes(4), interface, metric))

        if interface.gateway is not None:
            routes.append((bytes(4), 0, interface.gateway, interface, interface.metric))

    return routes


def _forward(route: tuple) -> tuple:
    prefix, length, next_hop, interface, metric = route
    loopback = interface.kind == IF_TYPE_LOOPBACK

    key = struct.pack('<I', 0) + prefix + bytes([length, 0, 0, 0]) + bytes(12) + interface.luid + interface.luid + next_hop + bytes(4)
    # lifetimes without end, the metric, the protocol (local, or a default route that a DHCP server gave), the flags
    rw = struct.pack('<5I4B4sI', 0, 0xffffffff, 0xffffffff, metric, 3 if next_hop != bytes(4) else 2, int(loopback), 1, 0, 1, bytes(4), 0)
    # the origin: manual
    return key, rw, bytes(20), struct.pack('<II', 0, interface.index)


def _entries(machine, module: bytes, table: int) -> Optional[tuple]:
    """(sizes, entries) of a table that has entries, each of them the (key, rw, dynamic, static) bytes, or None if it is not one"""

    if module == MODULE_NDIS and table == NDIS_IFINFO_TABLE:
        return NDIS_SIZES, [_ifinfo(interface) for interface in interfaces(machine)]

    if module == MODULE_IPV4 and table == IP_UNICAST_TABLE:
        return UNICAST_SIZES, [_unicast(interface, address, prefix) for interface in interfaces(machine) for address, prefix in interface.addresses]

    if module == MODULE_IPV4 and table == IP_FORWARD_TABLE:
        return FORWARD_SIZES, [_forward(route) for route in _routes(machine)]

    # no IPv6, and no neighbours: the tables are there, and empty
    empty = {(MODULE_IPV6, IP_UNICAST_TABLE): (24, 28, 8, 8), (MODULE_IPV6, IP_FORWARD_TABLE): (72, 32, 32, 8), (MODULE_IPV6, IP_NEIGHBOUR_TABLE): (32, 32, 16, 0),
             (MODULE_IPV4, IP_NEIGHBOUR_TABLE): (24, 32, 16, 0)}

    if (module, table) in empty:
        return empty[module, table], []

    return None


def _enumerate_all(machine, request: bytes, out_length: int) -> tuple:
    if len(request) != HEADER_ENUMERATE:
        return STATUS_INVALID_PARAMETER, b''

    module, (first, second, table, key_size, rw_size, dynamic_size, static_size, count) = request[8:24], struct.unpack('<8I', request[24:56])

    found = _entries(machine, module, table)

    if found is None:
        return STATUS_INVALID_PARAMETER, b''

    sizes, entries = found
    wanted = (key_size, rw_size, dynamic_size, static_size)

    if out_length < 4 + sum(wanted) * count:
        return STATUS_INVALID_PARAMETER, b''

    for size, mine in zip(wanted, sizes):
        if size and size != mine:
            return STATUS_INVALID_PARAMETER, b''

    # the arrays of keys, of read-write data, of dynamic data and of static data, one after the other, and a number of entries ahead of them
    status = STATUS_SUCCESS
    shown = entries

    if any(wanted):
        if count < len(entries):
            status, shown = STATUS_BUFFER_OVERFLOW, entries[:count]

    out = bytearray(struct.pack('<I', len(entries)).ljust(out_length, b'\x00'))
    offset = 4

    for part, size in enumerate(wanted):
        for i, entry in enumerate(shown if size else ()):
            out[offset + i * size:offset + (i + 1) * size] = entry[part]

        offset += size * count

    return status, bytes(out)


def _find(machine, module: bytes, table: int, key: bytes) -> Optional[tuple]:
    found = _entries(machine, module, table)

    if found is None:
        return None

    _, entries = found

    return next((entry for entry in entries if entry[0] == key), None)


def _get_all_parameters(machine, request: bytes, out_length: int) -> tuple:
    if len(request) < 48:
        return STATUS_INVALID_PARAMETER, b''

    module, (first, table, key_size, rw_size, dynamic_size, static_size) = request[8:24], struct.unpack('<6I', request[24:48])
    key = request[48:48 + key_size]

    if len(key) != key_size or out_length < rw_size + dynamic_size + static_size:
        return STATUS_INVALID_PARAMETER, b''

    if module in (MODULE_IPV4, MODULE_IPV6) and table == IP_COMPARTMENT_TABLE:
        if key_size != 4 or struct.unpack('<I', key)[0] != 1:
            return STATUS_NOT_SUPPORTED, b''

        ipv4 = module == MODULE_IPV4
        # not forwarding, ?, the default time to live; and how many interfaces, routes and addresses there are
        rw = struct.pack('<4I', 1, 0, DEFAULT_TTL, 0)
        dynamic = struct.pack('<4I', len(interfaces(machine)), len(_routes(machine)) if ipv4 else 0, 0, sum(len(i.addresses) for i in interfaces(machine)) if ipv4 else 0)

        return STATUS_SUCCESS, _pack_parts(((rw_size, rw), (dynamic_size, dynamic)), out_length)

    if module in (MODULE_IPV4, MODULE_IPV6) and table in (IP_ICMPSTATS_TABLE, IP_IPSTATS_TABLE):
        # the counters of a machine that has not sent anything
        dynamic = bytes(dynamic_size)
        static = struct.pack('<I', 60)[:static_size].ljust(static_size, b'\x00')

        return STATUS_SUCCESS, _pack_parts(((rw_size, bytes(rw_size)), (dynamic_size, dynamic), (static_size, static)), out_length)

    entry = _find(machine, module, table, key)

    if entry is None:
        return STATUS_OBJECT_NAME_NOT_FOUND, b''

    return STATUS_SUCCESS, _pack_parts(((rw_size, entry[1]), (dynamic_size, entry[2]), (static_size, entry[3])), out_length)


def _pack_parts(parts, out_length: int) -> bytes:
    return b''.join(data[:size] for size, data in parts).ljust(out_length, b'\x00')


def _get_parameter(machine, request: bytes, out_length: int) -> tuple:
    if len(request) < 44:
        return STATUS_INVALID_PARAMETER, b''

    module, (first, table, key_size, param_type, offset) = request[8:24], struct.unpack('<5I', request[24:44])
    key = request[44:44 + key_size]

    if len(key) != key_size or param_type > PARAM_STATIC:
        return STATUS_INVALID_PARAMETER, b''

    if module == MODULE_NDIS and table == NDIS_INDEX_LUID_TABLE:
        # the interface of an index: the LUID, which is the whole of the static data
        if param_type != PARAM_STATIC or out_length != 8 or offset != 0 or key_size != 4:
            return STATUS_INVALID_PARAMETER, b''

        index = struct.unpack('<I', key)[0]
        found = next((interface for interface in interfaces(machine) if interface.index == index), None)

        return (STATUS_SUCCESS, found.luid) if found else (STATUS_OBJECT_NAME_NOT_FOUND, b'')

    entry = _find(machine, module, table, key)

    if entry is None:
        return STATUS_OBJECT_NAME_NOT_FOUND, b''

    data = entry[param_type + 1]

    if offset + out_length > len(data):
        return STATUS_INVALID_PARAMETER, b''

    return STATUS_SUCCESS, data[offset:offset + out_length]


def answer(machine, code: int, request: bytes, out_length: int) -> Optional[tuple]:
    """(status, the bytes of the output) of a request for a table, or None if the request is not one of the tables"""

    if code == IOCTL_ENUMERATE_ALL:
        return _enumerate_all(machine, request, out_length)

    if code == IOCTL_GET_ALL_PARAMETERS:
        return _get_all_parameters(machine, request, out_length)

    if code == IOCTL_GET_PARAMETER:
        return _get_parameter(machine, request, out_length)

    return None
