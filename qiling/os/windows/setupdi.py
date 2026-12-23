#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""What the device installation functions of Wine's setupapi do not do, as far as a program that enables or disables a device needs it.

Wine's `SetupDiSetClassInstallParamsW` is a stub that fails, and `SetupDiCallClassInstaller` has no default action for `DIF_PROPERTYCHANGE`, which is
what a program asks for to enable, disable or restart a device: it ends in an error that says nothing. Here the first one keeps the parameters that the
program set for a device, and the second one does the property change of a device on the machine: its `ConfigFlags` in the registry, where
`CONFIGFLAG_DISABLED` is set to disable it and cleared to enable it (a change for the hardware profile only goes to the value of the profile). Every
other request of the installer is Wine's own code.

The device of a `SP_DEVINFO_DATA` is found the way Wine's setupapi 10.0 keeps it: `Reserved` is the address of its `struct device`, whose
`instanceId` is the instance of the registry key under `Enum`. Nothing of the host is touched, and no device exists besides those of the machine
(`machine.py`): a device that is not there is an error, as it is for Windows.
"""

import struct

from typing import Optional

from qiling import Qiling
from qiling.os.windows.api import DWORD, HANDLE, POINTER
from qiling.os.windows.const import REG_TYPES
from qiling.os.windows.fncc import MS64, winsdkapi
from qiling.os.windows.ntthread import set_last_error

ERROR_INVALID_PARAMETER = 87
ERROR_INVALID_USER_BUFFER = 1784
ERROR_NO_SUCH_DEVINST = 0xe000020b

DIF_PROPERTYCHANGE = 0x12

DICS_ENABLE, DICS_DISABLE, DICS_PROPCHANGE, DICS_START, DICS_STOP = 1, 2, 3, 4, 5
DICS_FLAG_GLOBAL, DICS_FLAG_CONFIGSPECIFIC = 1, 2

CONFIGFLAG_DISABLED = 1

# SP_DEVINFO_DATA of a 64 bit process: the size, the class GUID, the instance (a number), and the address of Wine's own record of the device
DEVINFO_DATA_SIZE = 32
DEVINFO_RESERVED = 24

# struct device of Wine 10.0: the set, the registry key and the phantom flag come before the instance id
DEVICE_INSTANCE_ID = 24

# SP_CLASSINSTALL_HEADER, and SP_PROPCHANGE_PARAMS, which has the header, the state change, the scope and the hardware profile
HEADER_SIZE = 8
PROPCHANGE_SIZE = 20

ENUM = 'HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Enum'
PROFILE_ENUM = 'HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Hardware Profiles\\0001\\System\\CurrentControlSet\\Enum'


def _parameters_of(ql: Qiling) -> dict:
    """The class install parameters that were set, by the instance of the device: (function, the bytes of the parameters)"""

    parameters = getattr(ql.os, 'setupdi_parameters', None)

    if parameters is None:
        parameters = ql.os.setupdi_parameters = {}

    return parameters


def _instance_of(ql: Qiling, data: int) -> Optional[str]:
    """The instance id of the device that a SP_DEVINFO_DATA stands for, or None if it is not one"""

    if not data or ql.mem.read_ptr(data, 4) != DEVINFO_DATA_SIZE:
        return None

    device = ql.mem.read_ptr(data + DEVINFO_RESERVED, 8)

    if not device or not ql.mem.is_mapped(device, DEVICE_INSTANCE_ID + 8):
        return None

    pointer = ql.mem.read_ptr(device + DEVICE_INSTANCE_ID, 8)

    if not pointer or not ql.mem.is_mapped(pointer, 2):
        return None

    return _read_wide(ql, pointer)


def _read_wide(ql: Qiling, pointer: int) -> str:
    units = bytearray()

    while len(units) < 2 * 512:
        unit = bytes(ql.mem.read(pointer + len(units), 2))

        if unit == b'\x00\x00':
            break

        units += unit

    return units.decode('utf-16le', errors='replace')


@winsdkapi(cc=MS64, params={'DeviceInfoSet': HANDLE, 'DeviceInfoData': POINTER, 'ClassInstallParams': POINTER, 'ClassInstallParamsSize': DWORD})
def hook_SetupDiSetClassInstallParamsW(ql: Qiling, address: int, params):
    instance = _instance_of(ql, params['DeviceInfoData'])

    if instance is None:
        return set_last_error(ql, ERROR_INVALID_PARAMETER)

    header, size = params['ClassInstallParams'], params['ClassInstallParamsSize']

    # no parameters clears those that were set
    if not header:
        if size:
            return set_last_error(ql, ERROR_INVALID_PARAMETER)

        _parameters_of(ql).pop(instance.casefold(), None)

        return 1

    if size < HEADER_SIZE or ql.mem.read_ptr(header, 4) != HEADER_SIZE:
        return set_last_error(ql, ERROR_INVALID_USER_BUFFER)

    function = ql.mem.read_ptr(header + 4, 4)

    if function == DIF_PROPERTYCHANGE and size != PROPCHANGE_SIZE:
        return set_last_error(ql, ERROR_INVALID_USER_BUFFER)

    _parameters_of(ql)[instance.casefold()] = (function, bytes(ql.mem.read(header, size)))

    return 1


def _change(ql: Qiling, instance: str, state: int, scope: int) -> bool:
    """Do a property change of the device with a registry key under Enum; False if there is no such device"""

    manager = ql.os.registry_manager
    key = f'{ENUM}\\{instance}'

    if not manager.key_exists(key):
        return False

    # starting, stopping and restarting leave the configuration alone: the device is not a driver here
    if state not in (DICS_ENABLE, DICS_DISABLE):
        return True

    if scope == DICS_FLAG_CONFIGSPECIFIC:
        key, name = f'{PROFILE_ENUM}\\{instance}', 'CSConfigFlags'

        if not manager.key_exists(key):
            manager.regconf.create(key)
    else:
        name = 'ConfigFlags'

    current = next((value for found, _, value in manager.values(key) if found.casefold() == name.casefold()), 0)
    flags = (current | CONFIGFLAG_DISABLED) if state == DICS_DISABLE else (current & ~CONFIGFLAG_DISABLED)

    manager.regconf.write(manager.regconf.canonical_key(key) or key, name, REG_TYPES['REG_DWORD'], flags)

    return True


def hook_SetupDiCallClassInstaller(ql: Qiling, address: int, name: str) -> None:
    """SetupDiCallClassInstaller(DI_FUNCTION InstallFunction, HDEVINFO DeviceInfoSet, PSP_DEVINFO_DATA DeviceInfoData): only DIF_PROPERTYCHANGE is
    answered here, for anything else the function that Wine has goes on"""

    regs = ql.arch.regs

    if regs.ecx != DIF_PROPERTYCHANGE:
        return

    instance = _instance_of(ql, regs.r8)

    if instance is None:
        result = set_last_error(ql, ERROR_INVALID_PARAMETER)
    else:
        kept = _parameters_of(ql).get(instance.casefold())

        if kept is None or kept[0] != DIF_PROPERTYCHANGE:
            result = set_last_error(ql, ERROR_INVALID_USER_BUFFER)
        else:
            state, scope, _ = struct.unpack_from('<III', kept[1], HEADER_SIZE)

            result = 1 if _change(ql, instance, state, scope) else set_last_error(ql, ERROR_NO_SUCH_DEVINST)

    # return to the caller, with the result
    regs.rax = result
    regs.arch_pc = ql.mem.read_ptr(regs.rsp, 8)
    regs.rsp += 8


# the functions of setupapi by the name they are exported with
EMULATIONS = {
    'SetupDiSetClassInstallParamsW': hook_SetupDiSetClassInstallParamsW,
    'SetupDiCallClassInstaller'    : hook_SetupDiCallClassInstaller
}
