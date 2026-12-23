#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import struct
import sys
import unittest

sys.path.append("..")

from qiling.os.windows.const import STATUS_BUFFER_OVERFLOW, STATUS_INVALID_PARAMETER, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS
from qiling.os.windows.machine import Adapter, Machine
from qiling.os.windows.ntnsitables import (
    FORWARD_SIZES, IOCTL_ENUMERATE_ALL, IOCTL_GET_ALL_PARAMETERS, IOCTL_GET_PARAMETER, IP_COMPARTMENT_TABLE, IP_FORWARD_TABLE, IP_UNICAST_TABLE, MODULE_IPV4,
    MODULE_IPV6, MODULE_NDIS, NDIS_IFINFO_TABLE, NDIS_INDEX_LUID_TABLE, NDIS_SIZES, PARAM_RW, PARAM_STATIC, UNICAST_SIZES, answer, interfaces
)


def module(guid: bytes) -> bytes:
    # NPI_MODULEID: the length, the type (a GUID), and the GUID
    return struct.pack('<HxxI', 24, 1) + guid


def enumerate_all(machine, guid: bytes, table: int, sizes: tuple, count: int, out_length: int = None) -> tuple:
    request = module(guid) + struct.pack('<8I', 1, 0, table, *sizes, count)
    wanted = 4 + sum(sizes) * count

    return answer(machine, IOCTL_ENUMERATE_ALL, request, wanted if out_length is None else out_length)


class NtNsiTablesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.machine = Machine()
        self.machine.adapters = [Adapter(name='Ethernet', mac='02:00:5e:10:00:01', address='192.168.1.50', prefix=24, gateway='192.168.1.1', speed_mbps=1000)]

    def test_the_machine_has_the_loopback_and_its_adapters_numbered_from_one(self):
        found = interfaces(self.machine)

        self.assertEqual([(i.index, i.name) for i in found], [(1, 'Loopback Pseudo-Interface 1'), (2, 'Ethernet')])
        self.assertEqual(found[1].mac, bytes([2, 0, 0x5e, 0x10, 0, 1]))

    def test_the_number_of_interfaces_is_answered_when_no_data_is_asked_for(self):
        status, data = enumerate_all(self.machine, MODULE_NDIS, NDIS_IFINFO_TABLE, (0, 0, 0, 0), 0)

        self.assertEqual(status, STATUS_SUCCESS)
        self.assertEqual(struct.unpack('<I', data)[0], 2)

    def test_the_interfaces_are_listed_with_their_keys_and_data(self):
        status, data = enumerate_all(self.machine, MODULE_NDIS, NDIS_IFINFO_TABLE, NDIS_SIZES, 4)

        self.assertEqual(status, STATUS_SUCCESS)
        self.assertEqual(struct.unpack_from('<I', data)[0], 2)

        # the keys, then the read-write data (the name is the alias), then the dynamic data, then the static data
        loopback, ethernet = struct.unpack_from('<QQ', data, 4)
        self.assertEqual(loopback, 1 << 24 | 24 << 48)
        self.assertEqual(ethernet, 2 << 24 | 6 << 48)

        rw = 4 + 8 * 4
        length, = struct.unpack_from('<H', data, rw + 20 + 1092)
        self.assertEqual(data[rw + 1092 + 20 + 2:rw + 1092 + 20 + 2 + length].decode('utf-16le'), 'Ethernet')

        static = rw + (1092 + 216) * 4
        index, = struct.unpack_from('<I', data, static + 600)
        self.assertEqual(index, 2)

    def test_a_list_that_is_too_short_says_how_long_it_is(self):
        status, data = enumerate_all(self.machine, MODULE_NDIS, NDIS_IFINFO_TABLE, (8, 0, 0, 0), 1)

        self.assertEqual(status, STATUS_BUFFER_OVERFLOW)
        self.assertEqual(struct.unpack_from('<I', data)[0], 2)
        self.assertEqual(struct.unpack_from('<Q', data, 4)[0], 1 << 24 | 24 << 48)

    def test_sizes_that_the_table_does_not_have_are_refused(self):
        self.assertEqual(enumerate_all(self.machine, MODULE_NDIS, NDIS_IFINFO_TABLE, (8, 10, 0, 0), 1)[0], STATUS_INVALID_PARAMETER)
        self.assertEqual(enumerate_all(self.machine, MODULE_NDIS, 99, (0, 0, 0, 0), 0)[0], STATUS_INVALID_PARAMETER)

    def test_the_addresses_are_the_ones_of_the_interfaces(self):
        status, data = enumerate_all(self.machine, MODULE_IPV4, IP_UNICAST_TABLE, UNICAST_SIZES, 2)

        self.assertEqual(status, STATUS_SUCCESS)
        self.assertEqual(struct.unpack_from('<I', data)[0], 2)

        key_loopback, key_ethernet = data[4:20], data[20:36]
        self.assertEqual(key_loopback[8:12], bytes([127, 0, 0, 1]))
        self.assertEqual(key_ethernet[8:12], bytes([192, 168, 1, 50]))

        # the prefix length of the network is in the read-write data
        rw = 4 + 16 * 2
        self.assertEqual(struct.unpack_from('<7I', data, rw)[4], 8)
        self.assertEqual(struct.unpack_from('<7I', data, rw + 28)[4], 24)

    def test_the_address_that_a_dhcp_server_gave_is_told_from_one_that_was_set(self):
        self.machine.adapters[0].dhcp = True

        _, data = enumerate_all(self.machine, MODULE_IPV4, IP_UNICAST_TABLE, UNICAST_SIZES, 2)
        rw = 4 + 16 * 2

        self.assertEqual(struct.unpack_from('<7I', data, rw)[2], 1)          # the loopback: manual
        self.assertEqual(struct.unpack_from('<7I', data, rw + 28)[2], 3)     # the adapter: DHCP

    def test_there_is_a_default_route_through_the_gateway(self):
        count = struct.unpack_from('<I', enumerate_all(self.machine, MODULE_IPV4, IP_FORWARD_TABLE, (0, 0, 0, 0), 0)[1])[0]
        status, data = enumerate_all(self.machine, MODULE_IPV4, IP_FORWARD_TABLE, FORWARD_SIZES, count)

        self.assertEqual(status, STATUS_SUCCESS)

        keys = [data[4 + i * 48:4 + (i + 1) * 48] for i in range(count)]
        routes = {(key[4:8], key[8]): key[40:44] for key in keys}

        self.assertEqual(routes[bytes(4), 0], bytes([192, 168, 1, 1]))
        self.assertIn((bytes([192, 168, 1, 0]), 24), routes)
        self.assertIn((bytes([127, 0, 0, 0]), 8), routes)

    def test_there_is_no_ipv6(self):
        for table, sizes in ((IP_UNICAST_TABLE, (24, 28, 8, 8)), (IP_FORWARD_TABLE, (72, 32, 32, 8))):
            status, data = enumerate_all(self.machine, MODULE_IPV6, table, sizes, 0)

            self.assertEqual((status, struct.unpack_from('<I', data)[0]), (STATUS_SUCCESS, 0))

    def test_an_interface_is_asked_for_by_its_key(self):
        key = struct.pack('<Q', 2 << 24 | 6 << 48)
        request = module(MODULE_NDIS) + struct.pack('<6I', 1, NDIS_IFINFO_TABLE, 8, 1092, 216, 600) + key

        status, data = answer(self.machine, IOCTL_GET_ALL_PARAMETERS, request, 1092 + 216 + 600)

        self.assertEqual(status, STATUS_SUCCESS)
        # up, connected, the largest packet and the speed of a gigabit
        self.assertEqual(struct.unpack_from('<5I4xQ', data, 1092), (1, 0, 1, 0, 1500, 1_000_000_000))

        unknown = module(MODULE_NDIS) + struct.pack('<6I', 1, NDIS_IFINFO_TABLE, 8, 1092, 216, 600) + struct.pack('<Q', 0x1234)

        self.assertEqual(answer(self.machine, IOCTL_GET_ALL_PARAMETERS, unknown, 1908)[0], STATUS_OBJECT_NAME_NOT_FOUND)

    def test_one_parameter_of_an_interface_is_asked_for_at_its_offset(self):
        key = struct.pack('<Q', 2 << 24 | 6 << 48)

        # the index, which is the first of the static data
        request = module(MODULE_NDIS) + struct.pack('<5I', 1, NDIS_IFINFO_TABLE, 8, PARAM_STATIC, 0) + key
        self.assertEqual(answer(self.machine, IOCTL_GET_PARAMETER, request, 4), (STATUS_SUCCESS, struct.pack('<I', 2)))

        # the name, which is the alias in the read-write data, after the GUID and the status
        request = module(MODULE_NDIS) + struct.pack('<5I', 1, NDIS_IFINFO_TABLE, 8, PARAM_RW, 20) + key
        status, data = answer(self.machine, IOCTL_GET_PARAMETER, request, 516)

        self.assertEqual((status, data[2:2 + struct.unpack_from('<H', data)[0]].decode('utf-16le')), (STATUS_SUCCESS, 'Ethernet'))

    def test_the_luid_of_an_index_is_asked_for(self):
        request = module(MODULE_NDIS) + struct.pack('<5I', 1, NDIS_INDEX_LUID_TABLE, 4, PARAM_STATIC, 0) + struct.pack('<I', 2)

        self.assertEqual(answer(self.machine, IOCTL_GET_PARAMETER, request, 8), (STATUS_SUCCESS, struct.pack('<Q', 2 << 24 | 6 << 48)))

        missing = module(MODULE_NDIS) + struct.pack('<5I', 1, NDIS_INDEX_LUID_TABLE, 4, PARAM_STATIC, 0) + struct.pack('<I', 9)

        self.assertEqual(answer(self.machine, IOCTL_GET_PARAMETER, missing, 8)[0], STATUS_OBJECT_NAME_NOT_FOUND)

    def test_the_compartment_counts_what_there_is(self):
        request = module(MODULE_IPV4) + struct.pack('<6I', 1, IP_COMPARTMENT_TABLE, 4, 16, 16, 0) + struct.pack('<I', 1)

        status, data = answer(self.machine, IOCTL_GET_ALL_PARAMETERS, request, 32)
        forwarding, _, ttl, _, interfaces_, routes, _, addresses = struct.unpack('<8I', data)

        self.assertEqual((status, forwarding, ttl, interfaces_, addresses), (STATUS_SUCCESS, 1, 128, 2, 2))
        self.assertEqual(routes, 5)

    def test_what_is_not_a_table_request_is_not_answered(self):
        self.assertIsNone(answer(self.machine, 0x123456, b'', 0))

    def test_a_machine_without_adapters_has_only_the_loopback(self):
        self.machine.adapters = []

        self.assertEqual([i.name for i in interfaces(self.machine)], ['Loopback Pseudo-Interface 1'])


if __name__ == '__main__':
    unittest.main()
