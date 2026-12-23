#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import struct
import sys
import unittest

sys.path.append("..")

from qiling.os.windows import hardware, smbios
from qiling.os.windows.machine import DEFAULT_DEVICES, Machine

HKLM = 'HKEY_LOCAL_MACHINE'


def walk(table: bytes) -> list:
    """(type, length, handle, strings) of each structure of an SMBIOS table"""

    found, at = [], 0

    while at < len(table):
        kind, length, handle = struct.unpack('<BBH', table[at:at + 4])
        text = at + length
        end = table.index(b'\x00\x00', text if table[text] else text - 1) + 2
        strings = [part.decode() for part in table[text:end - 2].split(b'\x00') if part]

        found.append((kind, length, handle, strings))
        at = end

        if kind == 127:
            break

    return found


class HardwareTest(unittest.TestCase):
    def setUp(self) -> None:
        self.machine = Machine.from_dict({
            'cpu': {'vendor': 'GenuineIntel', 'brand': 'Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz', 'family': 6, 'model': 79, 'stepping': 1, 'mhz': 2400, 'cores': 2, 'threads': 4},
            'memory': {'total_mb': 8192},
            'bios': {'vendor': 'Phoenix Technologies', 'version': 'A.1', 'date': '01/02/2020', 'manufacturer': 'HP', 'product': 'Z440', 'serial': 'CZC123', 'board_manufacturer': 'HP',
                     'board_product': '212B'},
            'os': {'product_name': 'Windows 10 Enterprise', 'build': '19044', 'owner': 'Someone'},
            'devices': [
                {'class': 'DiskDrive', 'name': 'WDC WD10EZEX', 'hardware_id': 'SCSI\\DiskWDC_WD10EZEX', 'serial': 'WD-1'},
                {'class': 'DiskDrive', 'name': 'Second Disk', 'hardware_id': 'SCSI\\DiskSecond', 'instance': 'x&y&0&01'},
                {'class': 'net', 'name': 'A NIC', 'hardware_id': 'PCI\\VEN_8086&DEV_1', 'manufacturer': 'Intel', 'service': 'e1'}
            ]
        })
        self.cpu = self.machine.processors(5)
        self.values = hardware.registry_values(self.machine, self.cpu, 'Qiling', 'C:\\Windows')

    def value(self, key: str, name: str):
        return self.values[f'{HKLM}\\{key}'][name].data

    def test_a_processor_is_made_for_each_logical_processor(self):
        keys = [key for key in self.values if 'CentralProcessor' in key]

        self.assertEqual(len(keys), 4)

        for i in range(4):
            key = f'HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\{i}'

            self.assertEqual(self.value(key, 'ProcessorNameString'), 'Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz')
            self.assertEqual(self.value(key, 'Identifier'), 'Intel64 Family 6 Model 79 Stepping 1')
            self.assertEqual((self.value(key, 'VendorIdentifier'), self.value(key, '~MHz')), ('GenuineIntel', 2400))

    def test_the_processors_of_the_profile_are_what_there_are_if_the_file_does_not_say(self):
        cpu = Machine().processors(5)

        self.assertEqual((cpu.cores, cpu.threads), (5, 5))
        self.assertEqual(Machine.from_dict({'cpu': {'threads': 8}}).processors(5).cores, 8)
        self.assertEqual(Machine.from_dict({'cpu': {'cores': 3}}).processors(5).threads, 3)

    def test_the_environment_tells_of_the_processor(self):
        self.assertEqual(hardware.environment(self.cpu), {
            'NUMBER_OF_PROCESSORS': '4', 'PROCESSOR_ARCHITECTURE': 'AMD64', 'PROCESSOR_IDENTIFIER': 'Intel64 Family 6 Model 79 Stepping 1, GenuineIntel',
            'PROCESSOR_LEVEL': '6', 'PROCESSOR_REVISION': '4f01'
        })

    def test_the_firmware_is_in_the_registry_where_programs_look_for_it(self):
        bios = 'HARDWARE\\DESCRIPTION\\System\\BIOS'

        self.assertEqual([self.value(bios, name) for name in ('BIOSVendor', 'BIOSVersion', 'BIOSReleaseDate', 'SystemManufacturer', 'SystemProductName', 'BaseBoardProduct')],
                         ['Phoenix Technologies', 'A.1', '01/02/2020', 'HP', 'Z440', '212B'])
        self.assertEqual(self.value('HARDWARE\\DESCRIPTION\\System', 'SystemBiosDate'), '01/02/2020')
        self.assertEqual(self.value('SYSTEM\\CurrentControlSet\\Control\\SystemInformation', 'SystemProductName'), 'Z440')

    def test_the_version_of_windows_is_in_the_registry(self):
        version = 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'

        self.assertEqual([self.value(version, name) for name in ('ProductName', 'CurrentBuild', 'CurrentBuildNumber', 'RegisteredOwner', 'SystemRoot')],
                         ['Windows 10 Enterprise', '19044', '19044', 'Someone', 'C:\\Windows'])
        self.assertEqual(self.value(version, 'CurrentMajorVersionNumber'), 10)

        # the owner is the user of the profile when the file does not say
        self.assertEqual(hardware.registry_values(Machine(), Machine().processors(1), 'Qiling', 'C:\\Windows')[f'{HKLM}\\{version}']['RegisteredOwner'].data, 'Qiling')

    def test_a_device_is_where_the_plug_and_play_manager_keeps_it_with_its_class(self):
        nic = f'{HKLM}\\SYSTEM\\CurrentControlSet\\Enum\\PCI\\VEN_8086&DEV_1'
        key = next(key for key in self.values if key.startswith(nic + '\\'))

        values = {name: value.data for name, value in self.values[key].items()}

        self.assertEqual((values['DeviceDesc'], values['Class'], values['Mfg'], values['Service'], values['HardwareID']), ('A NIC', 'Net', 'Intel', 'e1', ['PCI\\VEN_8086&DEV_1']))
        self.assertEqual(values['ClassGUID'], '{4d36e972-e325-11ce-b103-08002be2c10e}')

        # the class has the driver of the device
        self.assertEqual(self.values[f'{HKLM}\\SYSTEM\\CurrentControlSet\\Control\\Class\\{values["Driver"]}']['DriverDesc'].data, 'A NIC')

    def test_the_disks_are_on_the_scsi_bus_and_counted_by_the_disk_driver(self):
        unit = f'{HKLM}\\HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port %d\\Scsi Bus 0\\Target Id 0\\Logical Unit Id 0'

        self.assertEqual({name: value.data for name, value in self.values[unit % 0].items()},
                         {'Identifier': 'WDC WD10EZEX', 'Type': 'DiskPeripheral', 'DeviceName': 'Disk0', 'SerialNumber': 'WD-1'})
        self.assertEqual(self.values[unit % 1]['Identifier'].data, 'Second Disk')
        self.assertNotIn('SerialNumber', self.values[unit % 1])

        enum = 'SYSTEM\\CurrentControlSet\\Services\\disk\\Enum'

        self.assertEqual((self.value(enum, 'Count'), self.value(enum, '1')), (2, 'Enum\\SCSI\\DiskSecond\\x&y&0&01'))

    def test_the_default_machine_has_the_devices_of_a_plain_desktop_and_one_disk(self):
        values = hardware.registry_values(Machine(), Machine().processors(5), 'Qiling', 'C:\\Windows')

        self.assertEqual(len(DEFAULT_DEVICES), 6)
        self.assertEqual(values[f'{HKLM}\\SYSTEM\\CurrentControlSet\\Services\\disk\\Enum']['Count'].data, 1)

    def test_the_smbios_table_has_the_firmware_the_system_the_board_the_processor_and_the_memory(self):
        structures = walk(smbios.table(self.machine, self.cpu))
        kinds = [kind for kind, _, _, _ in structures]

        self.assertEqual(kinds, [0, 1, 2, 4, 17, 127])

        # the lengths that the standard gives for the versions of the structures that are used
        self.assertEqual([length for _, length, _, _ in structures], [24, 27, 15, 42, 27, 4])

        self.assertEqual(structures[0][3], ['Phoenix Technologies', 'A.1', '01/02/2020'])
        self.assertEqual(structures[1][3][:2] + structures[1][3][3:4], ['HP', 'Z440', 'CZC123'])
        self.assertEqual(structures[2][3][:2], ['HP', '212B'])
        self.assertIn('Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz', structures[3][3])

    def test_the_raw_table_says_how_long_it_is(self):
        raw = smbios.raw(self.machine, self.cpu)
        used_old_method, major, minor, revision, length = struct.unpack('<BBBBI', raw[:8])

        self.assertEqual((used_old_method, major, minor), (0, 3, 2))
        self.assertEqual(length, len(raw) - 8)

    def test_the_processor_structure_counts_the_cores_and_the_threads(self):
        processor = smbios.table(self.machine, self.cpu)
        at = processor.index(bytes([4, 42]))

        # cores, cores enabled, threads: the three bytes before the characteristics (2 bytes) and the second family (2 bytes)
        cores, enabled, threads = struct.unpack('<BBB', processor[at + 42 - 7:at + 42 - 4])

        self.assertEqual((cores, enabled, threads), (2, 2, 4))


if __name__ == "__main__":
    unittest.main()
