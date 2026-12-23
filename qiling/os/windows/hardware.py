#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""What a machine (see machine.py) looks like in the registry and in the environment: the places where Windows keeps what it knows of its
processors, firmware, version, devices and disks, and what programs read there.

The values are those of a Windows 10: the keys and names are the ones that the system makes, and the data is that of the machine. They are
made when a Wine-mode process is created, where the registry has no value of that name already, and what the `registry` entry of the machine
file says is put over them.
"""

from typing import Dict

from qiling.os.windows.machine import Cpu, Machine, RegistryValue

HKLM = 'HKEY_LOCAL_MACHINE'
CURRENT_CONTROL_SET = f'{HKLM}\\SYSTEM\\CurrentControlSet'

Values = Dict[str, Dict[str, RegistryValue]]


def _sz(data: str) -> RegistryValue:
    return RegistryValue('REG_SZ', data)


def _dword(data: int) -> RegistryValue:
    return RegistryValue('REG_DWORD', data)


def _multi(data: list) -> RegistryValue:
    return RegistryValue('REG_MULTI_SZ', data)


def environment(cpu: Cpu) -> Dict[str, str]:
    """The variables that tell of the processor"""

    return {
        'NUMBER_OF_PROCESSORS': str(cpu.threads),
        'PROCESSOR_ARCHITECTURE': 'AMD64',
        'PROCESSOR_IDENTIFIER': f'{cpu.identifier}, {cpu.vendor}',
        'PROCESSOR_LEVEL': str(cpu.family),
        'PROCESSOR_REVISION': f'{cpu.revision:04x}'
    }


def _processors(cpu: Cpu) -> Values:
    values = {}

    for i in range(cpu.threads):
        values[f'{HKLM}\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\{i}'] = {
            'ProcessorNameString': _sz(cpu.brand), 'VendorIdentifier': _sz(cpu.vendor), 'Identifier': _sz(cpu.identifier), '~MHz': _dword(cpu.mhz)
        }

    return values


def _firmware(machine: Machine) -> Values:
    bios = machine.bios

    return {
        f'{HKLM}\\HARDWARE\\DESCRIPTION\\System': {
            'Identifier': _sz('AT/AT COMPATIBLE'), 'SystemBiosDate': _sz(bios.date), 'SystemBiosVersion': _multi([f'{bios.manufacturer.upper()} - 1', bios.version, bios.vendor])
        },
        f'{HKLM}\\HARDWARE\\DESCRIPTION\\System\\BIOS': {
            'BIOSVendor': _sz(bios.vendor), 'BIOSVersion': _sz(bios.version), 'BIOSReleaseDate': _sz(bios.date), 'SystemManufacturer': _sz(bios.manufacturer),
            'SystemProductName': _sz(bios.product), 'SystemFamily': _sz(bios.family), 'SystemSKU': _sz(bios.product), 'SystemVersion': _sz(''),
            'BaseBoardManufacturer': _sz(bios.board_manufacturer), 'BaseBoardProduct': _sz(bios.board_product)
        },
        f'{CURRENT_CONTROL_SET}\\Control\\SystemInformation': {
            'BIOSVersion': _sz(bios.version), 'BIOSReleaseDate': _sz(bios.date), 'SystemManufacturer': _sz(bios.manufacturer), 'SystemProductName': _sz(bios.product)
        }
    }


def _version(machine: Machine, owner: str, windir: str) -> Values:
    info = machine.os

    return {f'{HKLM}\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion': {
        'ProductName': _sz(info.product_name), 'EditionID': _sz(info.edition), 'InstallationType': _sz('Client'),
        'CurrentVersion': _sz('6.3'), 'CurrentMajorVersionNumber': _dword(10), 'CurrentMinorVersionNumber': _dword(0),
        'CurrentBuild': _sz(info.build), 'CurrentBuildNumber': _sz(info.build), 'DisplayVersion': _sz(info.display_version), 'ReleaseId': _sz(info.display_version),
        'RegisteredOwner': _sz(info.owner or owner), 'RegisteredOrganization': _sz(info.organization), 'ProductId': _sz(info.product_id),
        'InstallDate': _dword(info.install_date), 'SystemRoot': _sz(windir), 'PathName': _sz(windir)
    }}


def _devices(machine: Machine) -> Values:
    values: Values = {}
    class_count: Dict[str, int] = {}
    disks = []

    for i, device in enumerate(machine.devices):
        instance = device.instance or f'4&{0x1a2b3c4d + i * 0x1111:08x}&0&{i:02x}'
        nth = class_count[device.device_class] = class_count.get(device.device_class, -1) + 1
        driver = f'{device.class_guid}\\{nth:04d}'

        entry = {
            'DeviceDesc': _sz(device.name), 'FriendlyName': _sz(device.name), 'HardwareID': _multi([device.hardware_id]), 'Class': _sz(device.class_name),
            'ClassGUID': _sz(device.class_guid), 'Mfg': _sz(device.manufacturer), 'Service': _sz(device.service), 'Driver': _sz(driver), 'ConfigFlags': _dword(0)
        }

        path = f'Enum\\{device.hardware_id}\\{instance}'

        values[f'{CURRENT_CONTROL_SET}\\{path}'] = entry
        values[f'{CURRENT_CONTROL_SET}\\Control\\Class\\{driver}'] = {
            'DriverDesc': _sz(device.name), 'ProviderName': _sz(device.manufacturer), 'DriverVersion': _sz('10.0.19041.1'), 'MatchingDeviceId': _sz(device.hardware_id.lower())
        }
        values.setdefault(f'{CURRENT_CONTROL_SET}\\Control\\Class\\{device.class_guid}', {'Class': _sz(device.class_name)})

        if device.device_class == 'diskdrive':
            disks.append((device, path))

    # the disks, where programs look for what is on the SCSI bus and for the drives that the disk driver has
    for n, (device, path) in enumerate(disks):
        unit = {'Identifier': _sz(device.name), 'Type': _sz('DiskPeripheral'), 'DeviceName': _sz(f'Disk{n}')}

        if device.serial:
            unit['SerialNumber'] = _sz(device.serial)

        values[f'{HKLM}\\HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port {n}\\Scsi Bus 0\\Target Id 0\\Logical Unit Id 0'] = unit

    if disks:
        values[f'{CURRENT_CONTROL_SET}\\Services\\disk\\Enum'] = {
            'Count': _dword(len(disks)), 'NextInstance': _dword(len(disks)), **{str(n): _sz(path) for n, (_, path) in enumerate(disks)}
        }

    return values


def registry_values(machine: Machine, cpu: Cpu, owner: str, windir: str) -> Values:
    """Every registry value that the sections of the machine make"""

    values: Values = {}

    for part in (_processors(cpu), _firmware(machine), _version(machine, owner, windir), _devices(machine)):
        values.update(part)

    return values
