#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import json
import os
import sys
import tempfile
import unittest

sys.path.append("..")

from qiling.exception import QlErrorBase
from qiling.os.windows.machine import DEFAULT_DEVICES, DEFAULT_SERVICES, Bios, Cpu, Device, Machine, Memory, OsInfo, RegistryValue, Service, Volume, machine_of

EXAMPLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'examples', 'scripts', 'wine-machine.example.json')


class MachineTest(unittest.TestCase):
    def test_nothing_said_is_the_default_machine(self):
        machine = Machine.from_dict({})

        self.assertEqual(machine.services, list(DEFAULT_SERVICES))
        self.assertEqual((machine.registry, machine.environment), ({}, {}))
        self.assertEqual(machine_of('').services, list(DEFAULT_SERVICES))

    def test_the_sections_that_the_file_says_replace_those_of_the_default_machine_one_by_one(self):
        machine = Machine.from_dict({'cpu': {'brand': 'A processor', 'cores': 2}, 'memory': {'total_mb': 2048}, 'bios': {'vendor': 'AMI'}, 'os': {'build': '19041'}, 'volume': {'label': 'C'}})

        self.assertEqual((machine.cpu.brand, machine.cpu.cores, machine.cpu.family), ('A processor', 2, Cpu().family))
        self.assertEqual((machine.memory, machine.bios.vendor, machine.bios.product), (Memory(2048), 'AMI', Bios().product))
        self.assertEqual((machine.os.build, machine.os.product_name, machine.volume), ('19041', OsInfo().product_name, Volume(label='C')))
        self.assertEqual(machine.devices, list(DEFAULT_DEVICES))

    def test_the_volume_serial_is_a_number_or_its_hexadecimal_digits(self):
        self.assertEqual(Machine.from_dict({'volume': {'serial': '1A2B3C4D'}}).volume.serial, 0x1a2b3c4d)
        self.assertEqual(Machine.from_dict({'volume': {'serial': 255}}).volume.serial, 255)

    def test_devices_replace_the_default_ones_and_add_devices_adds_to_what_there_is(self):
        device = {'class': 'Keyboard', 'name': 'A keyboard', 'hardware_id': 'HID\\VID_1&PID_2'}

        self.assertEqual(Machine.from_dict({'devices': []}).devices, [])
        self.assertEqual(Machine.from_dict({'devices': [device]}).devices, [Device('keyboard', 'A keyboard', 'HID\\VID_1&PID_2')])
        self.assertEqual(len(Machine.from_dict({'add_devices': [device]}).devices), len(DEFAULT_DEVICES) + 1)

        # the class is not told apart by its case
        self.assertEqual(Machine.from_dict({'devices': [{**device, 'class': 'KEYBOARD'}]}).devices[0].class_name, 'Keyboard')

    def test_services_replace_the_default_ones_and_add_services_adds_to_what_there_is(self):
        self.assertEqual(Machine.from_dict({'services': []}).services, [])

        replaced = Machine.from_dict({'services': [{'name': 'Only'}]})
        self.assertEqual([service.name for service in replaced.services], ['Only'])

        added = Machine.from_dict({'add_services': [{'name': 'Extra'}]})
        self.assertEqual([service.name for service in added.services], [service.name for service in DEFAULT_SERVICES] + ['Extra'])

        both = Machine.from_dict({'services': [{'name': 'A'}], 'add_services': [{'name': 'B'}]})
        self.assertEqual([service.name for service in both.services], ['A', 'B'])

    def test_a_service_has_the_defaults_of_a_service_that_shares_a_process_and_runs(self):
        service = Machine.from_dict({'services': [{'name': 'Bare'}]}).services[0]

        self.assertEqual(service, Service('Bare', '', 0x20, 2, True, ''))
        self.assertEqual((service.display_name, service.image_path), ('Bare', 'C:\\Windows\\System32\\svchost.exe -k Bare'))

    def test_types_and_start_types_are_given_by_name_or_number(self):
        services = Machine.from_dict({'services': [
            {'name': 'A', 'type': 'kernel', 'start': 'boot'}, {'name': 'B', 'type': 2, 'start': 4}, {'name': 'C', 'type': 'OWN', 'start': 'Demand', 'running': False, 'image': 'C:\\c.exe'}
        ]}).services

        self.assertEqual([(service.type, service.start) for service in services], [(1, 0), (2, 4), (0x10, 3)])
        self.assertEqual((services[2].running, services[2].image_path), (False, 'C:\\c.exe'))

    def test_registry_values_are_text_numbers_or_typed_and_keys_have_a_known_root(self):
        machine = Machine.from_dict({'registry': {
            'HKLM\\SOFTWARE\\Vendor': {'Name': 'text', 'Count': 3, 'Blob': {'type': 'REG_BINARY', 'hex': '0a0b'}, 'Many': {'type': 'REG_MULTI_SZ', 'value': ['a', 'b']},
                                       'Big': {'type': 'REG_QWORD', 'value': 2 ** 40}},
            'hkey_current_user/Software/Mine/': {'X': 'y'}
        }})

        self.assertEqual(machine.registry['HKEY_LOCAL_MACHINE\\SOFTWARE\\Vendor'], {
            'Name': RegistryValue('REG_SZ', 'text'), 'Count': RegistryValue('REG_DWORD', 3), 'Blob': RegistryValue('REG_BINARY', '0a0b'),
            'Many': RegistryValue('REG_MULTI_SZ', ['a', 'b']), 'Big': RegistryValue('REG_QWORD', 2 ** 40)
        })
        self.assertEqual(machine.registry['HKEY_CURRENT_USER\\Software\\Mine'], {'X': RegistryValue('REG_SZ', 'y')})

    def test_environment_values_are_text(self):
        self.assertEqual(Machine.from_dict({'environment': {'A': 'b', 'N': 5}}).environment, {'A': 'b', 'N': '5'})

    def test_what_is_not_valid_is_refused_saying_what_it_is(self):
        cases = {
            'unknown entries: servics': {'servics': []},
            'has to be an object': [],
            '"services" has to be a list': {'services': {}},
            'a "name"': {'services': [{}]},
            'unknown entries: tpye': {'services': [{'name': 'a', 'tpye': 1}]},
            "'bogus' is not one of": {'services': [{'name': 'a', 'type': 'bogus'}]},
            'the type 3 is not one of': {'services': [{'name': 'a', 'type': 3}]},
            'the start type 9': {'services': [{'name': 'a', 'start': 9}]},
            '"running" has to be true or false': {'services': [{'name': 'a', 'running': 'yes'}]},
            'not a name that a service can have': {'services': [{'name': 'a\\b'}]},
            'listed twice': {'services': [{'name': 'a'}, {'name': 'A'}]},
            'has to start with HKLM or HKCU': {'registry': {'HKXX\\a': {}}},
            'name a key below it': {'registry': {'HKLM': {}}},
            'has to map names of values': {'registry': {'HKLM\\a': 3}},
            'is not a type of registry value': {'registry': {'HKLM\\a': {'v': {'type': 'REG_NOPE', 'value': 1}}}},
            '"hex" has to be hexadecimal': {'registry': {'HKLM\\a': {'v': {'type': 'REG_BINARY', 'hex': 'zz'}}}},
            'a "value" is needed': {'registry': {'HKLM\\a': {'v': {'type': 'REG_SZ'}}}},
            'a list of text': {'registry': {'HKLM\\a': {'v': {'type': 'REG_MULTI_SZ', 'value': 'a'}}}},
            'fit 32 bits': {'registry': {'HKLM\\a': {'v': 2 ** 32}}},
            'has to map names to text': {'environment': []},
            '"cpu" has to be an object': {'cpu': 3},
            'cpu: unknown entries: ghz': {'cpu': {'ghz': 3}},
            "cpu.vendor: 'VIA' is not one of": {'cpu': {'vendor': 'VIA'}},
            'cpu.brand: it has to be text of at most 48': {'cpu': {'brand': 'x' * 49}},
            'cpu.stepping: it has to be a whole number from 0 to 15': {'cpu': {'stepping': 16}},
            'cpu.cores: it has to be a whole number from 1 to 64': {'cpu': {'cores': 0}},
            'cannot be fewer than the cores': {'cpu': {'cores': 8, 'threads': 4}},
            'memory.total_mb': {'memory': {'total_mb': 10}},
            'bios: unknown entries: vender': {'bios': {'vender': 'x'}},
            'os.install_date': {'os': {'install_date': -1}},
            '32 bits': {'volume': {'serial': 'xyz'}},
            'more free than there is room': {'volume': {'size_gb': 10, 'free_gb': 20}},
            'is not a class of device': {'devices': [{'class': 'Toaster', 'name': 'x', 'hardware_id': 'A\\B'}]},
            'a "class", a "name" and a "hardware_id"': {'devices': [{'class': 'Net'}]},
            'an enumerator and a device': {'devices': [{'class': 'Net', 'name': 'x', 'hardware_id': 'PCI'}]},
            'devices[0]: unknown entries: vendor': {'devices': [{'class': 'Net', 'name': 'x', 'hardware_id': 'PCI\\A', 'vendor': 'x'}]}
        }

        for message, data in cases.items():
            with self.subTest(message):
                with self.assertRaises(ValueError) as caught:
                    Machine.from_dict(data)

                self.assertIn(message, str(caught.exception))

    def test_adapters_have_defaults_and_are_checked(self):
        self.assertEqual([a.name for a in Machine().adapters], ['Ethernet'])
        self.assertEqual(Machine.from_dict({'adapters': []}).adapters, [])

        machine = Machine.from_dict({'adapters': [{'name': 'Wi-Fi', 'address': '10.0.0.7', 'prefix': 16, 'gateway': '', 'dns': '9.9.9.9', 'mac': 'AA-BB-CC-DD-EE-FF', 'dhcp': False}, {'name': 'LAN'}]})
        wifi, lan = machine.adapters

        self.assertEqual((wifi.address, wifi.prefix, wifi.gateway, wifi.dns, wifi.mac, wifi.dhcp), ('10.0.0.7', 16, '', ('9.9.9.9',), 'aa:bb:cc:dd:ee:ff', False))
        self.assertNotEqual(wifi.mac, lan.mac)

        for bad, text in (({'address': '300.1.1.1'}, 'adapters\\[0\\].address: it has to be an IPv4 address'), ({'mac': 'xyz'}, 'adapters\\[0\\].mac'),
                          ({'prefix': 33}, 'adapters\\[0\\].prefix'), ({'dhcp': 'yes'}, 'adapters\\[0\\].dhcp'), ({'colour': 'red'}, 'unknown entries: colour')):
            with self.assertRaisesRegex(ValueError, text):
                Machine.from_dict({'adapters': [bad]})

        with self.assertRaisesRegex(ValueError, 'listed twice'):
            Machine.from_dict({'adapters': [{'name': 'A'}, {'name': 'a'}]})

    def test_hosts_map_names_to_addresses(self):
        self.assertEqual(Machine().hosts, {})
        self.assertEqual(Machine.from_dict({'hosts': {'Update.Example.com': '203.0.113.7', 'intranet': '10.0.0.5'}}).hosts, {'update.example.com': '203.0.113.7', 'intranet': '10.0.0.5'})

        with self.assertRaisesRegex(ValueError, 'is not a host name'):
            Machine.from_dict({'hosts': {'not a name': '10.0.0.5'}})

        with self.assertRaisesRegex(ValueError, 'hosts.intranet: it has to be an IPv4 address'):
            Machine.from_dict({'hosts': {'intranet': 'here'}})

        with self.assertRaisesRegex(ValueError, 'has to map names to addresses'):
            Machine.from_dict({'hosts': ['intranet']})

    def test_servers_have_defaults_and_are_checked(self):
        self.assertEqual(Machine().servers, [])

        machine = Machine.from_dict({'servers': [{'port': 80, 'address': '203.0.113.7', 'protocol': 'tcp', 'reply': 'HTTP/1.0 200 OK'},
                                                 {'port': 53, 'protocol': 'udp', 'reply': {'hex': '8180'}}, {'port': 7, 'echo': True, 'greeting': 'echo ready'}]})
        web, dns, echo = machine.servers

        self.assertEqual((web.address, web.port, web.protocol, web.reply), ('203.0.113.7', 80, 'tcp', b'HTTP/1.0 200 OK'))
        self.assertEqual((dns.address, dns.protocol, dns.reply), ('0.0.0.0', 'udp', b'\x81\x80'))
        self.assertEqual((echo.protocol, echo.echo, echo.greeting), ('both', True, b'echo ready'))

        for bad, text in (({'address': '10.0.0.1'}, 'a server has to be an object with a "port"'), ({'port': 0}, 'servers\\[0\\].port'), ({'port': 1, 'protocol': 'icmp'}, 'protocol'),
                          ({'port': 1, 'reply': 5}, 'it has to be text or'), ({'port': 1, 'reply': {'hex': 'zz'}}, 'it has to be text or'), ({'port': 1, 'echo': 'yes'}, 'echo'),
                          ({'port': 1, 'protocol': 'udp', 'greeting': 'hi'}, 'nobody to greet'), ({'port': 1, 'colour': 1}, 'unknown entries: colour')):
            with self.assertRaisesRegex(ValueError, text):
                Machine.from_dict({'servers': [bad]})

        with self.assertRaisesRegex(ValueError, 'listed twice'):
            Machine.from_dict({'servers': [{'port': 80}, {'port': 80}]})

    def test_a_file_is_read_and_its_errors_name_the_file(self):
        self.assertEqual(Machine.load(EXAMPLE).services[-1].name, 'VBoxService')

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'machine.json')

            with open(path, 'w') as f:
                json.dump({'services': [{'name': 'a', 'start': 9}]}, f)

            with self.assertRaisesRegex(QlErrorBase, 'machine.json: services\\[0\\]: the start type 9'):
                Machine.load(path)

            with open(path, 'w') as f:
                f.write('{not json')

            with self.assertRaisesRegex(QlErrorBase, 'is not JSON'):
                Machine.load(path)

            with self.assertRaisesRegex(QlErrorBase, 'cannot read the machine file'):
                Machine.load(os.path.join(directory, 'missing.json'))


if __name__ == "__main__":
    unittest.main()
