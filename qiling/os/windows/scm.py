#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""The service control manager, for programs that install and start services and drivers.

Wine's advapi32 and sechost talk to services.exe over RPC on named pipes, and nothing of that exists here, so the functions that
programs call (OpenSCManagerW, CreateServiceW, OpenServiceW, StartServiceW, ControlService, QueryServiceStatus[Ex], DeleteService,
CloseServiceHandle) are answered by the emulator: they take the place of the real functions through `WineApiHooks`.

A service is its key under HKLM\\System\\CurrentControlSet\\Services, with Type, Start, ErrorControl, ImagePath and the other values the
program gave, and whether it is running, which the emulator keeps. Their configuration is read and changed (QueryServiceConfigW,
ChangeServiceConfigW) and they are listed (EnumServicesStatusW and Ex) from that key, where only a key with a Type counts. Starting a service only marks it running: the executable or the
kernel driver is not run. Nothing outside the emulator is touched.
"""

import struct

from qiling import Qiling
from qiling.os.windows.const import REG_TYPES
from qiling.os.windows.fncc import MS64, winsdkapi
from qiling.os.windows.api import DWORD, HANDLE, LPCWSTR, LPDWORD, POINTER
from qiling.os.windows.handle import Handle
from qiling.os.windows.ntthread import set_last_error

SERVICES_KEY = 'HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services'

# error codes
ERROR_INVALID_HANDLE = 6
ERROR_MORE_DATA = 234
ERROR_INVALID_PARAMETER = 87
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_INVALID_NAME = 123
ERROR_INVALID_LEVEL = 124
ERROR_DATABASE_DOES_NOT_EXIST = 1065
ERROR_SERVICE_DOES_NOT_EXIST = 1060
ERROR_SERVICE_ALREADY_RUNNING = 1056
ERROR_SERVICE_DISABLED = 1058
ERROR_SERVICE_NOT_ACTIVE = 1062
ERROR_INVALID_SERVICE_CONTROL = 1052
ERROR_SERVICE_EXISTS = 1073

# service types, start types, states and controls
SERVICE_KERNEL_DRIVER = 0x1
SERVICE_FILE_SYSTEM_DRIVER = 0x2
SERVICE_WIN32_OWN_PROCESS = 0x10
SERVICE_WIN32_SHARE_PROCESS = 0x20
SERVICE_INTERACTIVE_PROCESS = 0x100
SERVICE_DISABLED = 4
SERVICE_NO_CHANGE = 0xffffffff

# what EnumServicesStatus asks for: the types (drivers, programs) and the states (running, not running)
SERVICE_ACTIVE = 1
SERVICE_INACTIVE = 2

SERVICE_STOPPED = 1
SERVICE_RUNNING = 4

SERVICE_CONTROL_STOP = 1
SERVICE_CONTROL_INTERROGATE = 4
SERVICE_ACCEPT_STOP = 1

SC_STATUS_PROCESS_INFO = 0

# the names that may not be a service's: the key has path separators
MAX_SERVICE_NAME = 256


class NtScmHandle:
    """What a handle to the service control manager refers to"""


class NtServiceHandle:
    """What a handle to a service refers to"""

    def __init__(self, name: str) -> None:
        self.name = name


# the services that a Windows 10 machine is running once it is up, as a fixed set: enough for what a program that lists services expects to
# find, not a recording of any machine. Name, display name, type (0x20 shares a process, 0x10 has its own) and start type (2 is automatic)
DEFAULT_SERVICES = (
    ('BFE', 'Base Filtering Engine', 0x20, 2),
    ('BrokerInfrastructure', 'Background Tasks Infrastructure Service', 0x20, 2),
    ('CryptSvc', 'Cryptographic Services', 0x20, 2),
    ('DcomLaunch', 'DCOM Server Process Launcher', 0x20, 2),
    ('Dhcp', 'DHCP Client', 0x20, 2),
    ('Dnscache', 'DNS Client', 0x20, 2),
    ('EventLog', 'Windows Event Log', 0x20, 2),
    ('LanmanWorkstation', 'Workstation', 0x20, 2),
    ('PlugPlay', 'Plug and Play', 0x20, 3),
    ('Power', 'Power', 0x20, 2),
    ('ProfSvc', 'User Profile Service', 0x20, 2),
    ('RpcEptMapper', 'RPC Endpoint Mapper', 0x20, 2),
    ('RpcSs', 'Remote Procedure Call (RPC)', 0x20, 2),
    ('SamSs', 'Security Accounts Manager', 0x20, 2),
    ('Schedule', 'Task Scheduler', 0x20, 2),
    ('SENS', 'System Event Notification Service', 0x20, 2),
    ('Winmgmt', 'Windows Management Instrumentation', 0x20, 2),
)


def seed_services(ql: Qiling) -> None:
    """Make the default services, running, unless the registry has them"""

    regconf = ql.os.registry_manager.regconf

    for name, display, kind, start in DEFAULT_SERVICES:
        if not _exists(ql, name):
            key = regconf.canonical_key(_key(name)) or _key(name)

            for value, data, reg_type in (('Type', kind, 'REG_DWORD'), ('Start', start, 'REG_DWORD'), ('ErrorControl', 1, 'REG_DWORD'),
                                          ('ImagePath', f'C:\\Windows\\System32\\svchost.exe -k {name}', 'REG_EXPAND_SZ'), ('DisplayName', display, 'REG_SZ')):
                regconf.write(key, value, REG_TYPES[reg_type], data)

        _services(ql).add(name.casefold())


def _services(ql: Qiling) -> dict:
    """The services that are running, by name in lower case"""

    running = getattr(ql.os, 'nt_running_services', None)

    if running is None:
        running = ql.os.nt_running_services = set()

    return running


def _key(name: str) -> str:
    return f'{SERVICES_KEY}\\{name}'


def _exists(ql: Qiling, name: str) -> bool:
    return ql.os.registry_manager.key_exists(_key(name))


def _values(ql: Qiling, name: str) -> dict:
    return {value.casefold(): data for value, _, data in ql.os.registry_manager.values(_key(name))}


def _handle_of(ql: Qiling, value: int, kind: type):
    handle = ql.os.handle_manager.get(value)

    return handle.obj if handle is not None and isinstance(handle.obj, kind) else None


def _status(ql: Qiling, name: str) -> tuple:
    """(type, state, controls accepted) of a service"""

    running = name.casefold() in _services(ql)

    return _values(ql, name).get('type', SERVICE_WIN32_OWN_PROCESS), SERVICE_RUNNING if running else SERVICE_STOPPED, SERVICE_ACCEPT_STOP if running else 0


def _write_status(ql: Qiling, pointer: int, name: str) -> None:
    """SERVICE_STATUS: type, state, controls accepted, win32 and specific exit codes, check point, wait hint"""

    kind, state, accepted = _status(ql, name)

    for i, value in enumerate((kind, state, accepted, 0, 0, 0, 0)):
        ql.mem.write_ptr(pointer + 4 * i, value, 4)


@winsdkapi(cc=MS64, params={'lpMachineName': LPCWSTR, 'lpDatabaseName': LPCWSTR, 'dwDesiredAccess': DWORD})
def hook_OpenSCManagerW(ql: Qiling, address: int, params):
    database = params['lpDatabaseName']

    # the only database that there is is the one of the services that are active
    if database and database.casefold() != 'servicesactive':
        return set_last_error(ql, ERROR_DATABASE_DOES_NOT_EXIST)

    handle = Handle(obj=NtScmHandle(), permissions=params['dwDesiredAccess'])
    ql.os.handle_manager.append(handle)

    return handle.id


@winsdkapi(cc=MS64, params={
    'hSCManager': HANDLE, 'lpServiceName': LPCWSTR, 'lpDisplayName': LPCWSTR, 'dwDesiredAccess': DWORD, 'dwServiceType': DWORD,
    'dwStartType': DWORD, 'dwErrorControl': DWORD, 'lpBinaryPathName': LPCWSTR, 'lpLoadOrderGroup': LPCWSTR, 'lpdwTagId': LPDWORD,
    'lpDependencies': POINTER, 'lpServiceStartName': LPCWSTR, 'lpPassword': LPCWSTR
})
def hook_CreateServiceW(ql: Qiling, address: int, params):
    if _handle_of(ql, params['hSCManager'], NtScmHandle) is None:
        return set_last_error(ql, ERROR_INVALID_HANDLE)

    name = params['lpServiceName']

    if not name or len(name) > MAX_SERVICE_NAME or '/' in name or '\\' in name:
        return set_last_error(ql, ERROR_INVALID_NAME)

    kind, start = params['dwServiceType'], params['dwStartType']
    binary = params['lpBinaryPathName']

    # the types, with the interactive flag that a process may have, and the start types, 0 to 4; the program is needed except for a driver that
    # is a part of the system, and nothing here knows of those
    if (kind & ~SERVICE_INTERACTIVE_PROCESS) not in (SERVICE_KERNEL_DRIVER, SERVICE_FILE_SYSTEM_DRIVER, SERVICE_WIN32_OWN_PROCESS, SERVICE_WIN32_SHARE_PROCESS) \
            or start > SERVICE_DISABLED or not binary:
        return set_last_error(ql, ERROR_INVALID_PARAMETER)

    if _exists(ql, name):
        return set_last_error(ql, ERROR_SERVICE_EXISTS)

    regconf = ql.os.registry_manager.regconf
    key = regconf.canonical_key(_key(name)) or _key(name)

    def write(value: str, data, reg_type: str) -> None:
        regconf.write(key, value, REG_TYPES[reg_type], data)

    write('Type', kind, 'REG_DWORD')
    write('Start', start, 'REG_DWORD')
    write('ErrorControl', params['dwErrorControl'], 'REG_DWORD')
    write('ImagePath', binary, 'REG_EXPAND_SZ')

    for value, option in (('DisplayName', 'lpDisplayName'), ('Group', 'lpLoadOrderGroup'), ('ObjectName', 'lpServiceStartName')):
        if params[option]:
            write(value, params[option], 'REG_SZ')

    handle = Handle(obj=NtServiceHandle(name), name=name, permissions=params['dwDesiredAccess'])
    ql.os.handle_manager.append(handle)

    return handle.id


@winsdkapi(cc=MS64, params={'hSCManager': HANDLE, 'lpServiceName': LPCWSTR, 'dwDesiredAccess': DWORD})
def hook_OpenServiceW(ql: Qiling, address: int, params):
    if _handle_of(ql, params['hSCManager'], NtScmHandle) is None:
        return set_last_error(ql, ERROR_INVALID_HANDLE)

    name = params['lpServiceName']

    if not name:
        return set_last_error(ql, ERROR_INVALID_PARAMETER)

    if not _exists(ql, name):
        return set_last_error(ql, ERROR_SERVICE_DOES_NOT_EXIST)

    handle = Handle(obj=NtServiceHandle(name), name=name, permissions=params['dwDesiredAccess'])
    ql.os.handle_manager.append(handle)

    return handle.id


def _service(ql: Qiling, value: int):
    """The name of the service that a handle refers to, if it still exists"""

    service = _handle_of(ql, value, NtServiceHandle)

    return service.name if service is not None and _exists(ql, service.name) else None


@winsdkapi(cc=MS64, params={'hService': HANDLE, 'dwNumServiceArgs': DWORD, 'lpServiceArgVectors': POINTER})
def hook_StartServiceW(ql: Qiling, address: int, params):
    name = _service(ql, params['hService'])

    if name is None:
        return set_last_error(ql, ERROR_INVALID_HANDLE)

    if name.casefold() in _services(ql):
        return set_last_error(ql, ERROR_SERVICE_ALREADY_RUNNING)

    if _values(ql, name).get('start') == SERVICE_DISABLED:
        return set_last_error(ql, ERROR_SERVICE_DISABLED)

    _services(ql).add(name.casefold())

    ql.log.warning(f'service {name} is marked as running: its {"driver" if _status(ql, name)[0] & 3 else "program"} is not run')

    return 1


@winsdkapi(cc=MS64, params={'hService': HANDLE, 'dwControl': DWORD, 'lpServiceStatus': POINTER})
def hook_ControlService(ql: Qiling, address: int, params):
    name = _service(ql, params['hService'])

    if name is None:
        return set_last_error(ql, ERROR_INVALID_HANDLE)

    control = params['dwControl']

    if control == SERVICE_CONTROL_STOP:
        if name.casefold() not in _services(ql):
            return set_last_error(ql, ERROR_SERVICE_NOT_ACTIVE)

        _services(ql).discard(name.casefold())

    elif control != SERVICE_CONTROL_INTERROGATE:
        return set_last_error(ql, ERROR_INVALID_SERVICE_CONTROL)

    elif name.casefold() not in _services(ql):
        return set_last_error(ql, ERROR_SERVICE_NOT_ACTIVE)

    _write_status(ql, params['lpServiceStatus'], name)

    return 1


@winsdkapi(cc=MS64, params={'hService': HANDLE, 'lpServiceStatus': POINTER})
def hook_QueryServiceStatus(ql: Qiling, address: int, params):
    name = _service(ql, params['hService'])

    if name is None:
        return set_last_error(ql, ERROR_INVALID_HANDLE)

    _write_status(ql, params['lpServiceStatus'], name)

    return 1


@winsdkapi(cc=MS64, params={'hService': HANDLE, 'InfoLevel': DWORD, 'lpBuffer': POINTER, 'cbBufSize': DWORD, 'pcbBytesNeeded': LPDWORD})
def hook_QueryServiceStatusEx(ql: Qiling, address: int, params):
    name = _service(ql, params['hService'])

    if name is None:
        return set_last_error(ql, ERROR_INVALID_HANDLE)

    if params['InfoLevel'] != SC_STATUS_PROCESS_INFO:
        return set_last_error(ql, ERROR_INVALID_LEVEL)

    # SERVICE_STATUS_PROCESS: the status, the id of the process of the service (none) and its flags
    size = 36

    ql.mem.write_ptr(params['pcbBytesNeeded'], size, 4)

    if params['cbBufSize'] < size:
        return set_last_error(ql, ERROR_INSUFFICIENT_BUFFER)

    _write_status(ql, params['lpBuffer'], name)
    ql.mem.write(params['lpBuffer'] + 28, b'\x00' * 8)

    return 1


@winsdkapi(cc=MS64, params={'hService': HANDLE})
def hook_DeleteService(ql: Qiling, address: int, params):
    name = _service(ql, params['hService'])

    if name is None:
        return set_last_error(ql, ERROR_INVALID_HANDLE)

    # the program of the service goes on, as on Windows, until it is stopped; here the service just is not found any more
    ql.os.registry_manager.regconf.remove_key(ql.os.registry_manager.regconf.canonical_key(_key(name)) or _key(name))

    return 1


def _text(ql: Qiling, name: str, value: str, default: str = '') -> str:
    data = _values(ql, name).get(value.casefold(), default)

    return data if isinstance(data, str) else default


def _wide(text: str) -> bytes:
    return text.encode('utf-16le') + b'\x00\x00'


class _Strings:
    """The strings that follow a structure in a buffer: add one, get the address it will have"""

    def __init__(self, start: int) -> None:
        self.start = start
        self.data = b''

    def add(self, text: str) -> int:
        address = self.start + len(self.data)
        self.data += _wide(text)

        return address


def _validate(kind: int, start: int, error_control=0) -> bool:
    return (kind & ~SERVICE_INTERACTIVE_PROCESS) in (SERVICE_KERNEL_DRIVER, SERVICE_FILE_SYSTEM_DRIVER, SERVICE_WIN32_OWN_PROCESS, SERVICE_WIN32_SHARE_PROCESS) \
        and start <= SERVICE_DISABLED


# QUERY_SERVICE_CONFIGW: type, start, error control, binary path, load order group, tag, dependencies, start name, display name
QUERY_SERVICE_CONFIG_SIZE = 64


@winsdkapi(cc=MS64, params={'hService': HANDLE, 'lpServiceConfig': POINTER, 'cbBufSize': DWORD, 'pcbBytesNeeded': LPDWORD})
def hook_QueryServiceConfigW(ql: Qiling, address: int, params):
    name = _service(ql, params['hService'])

    if name is None:
        return set_last_error(ql, ERROR_INVALID_HANDLE)

    values = _values(ql, name)
    kind = values.get('type', SERVICE_WIN32_OWN_PROCESS)

    strings = _Strings(params['lpServiceConfig'] + QUERY_SERVICE_CONFIG_SIZE)

    binary = strings.add(_text(ql, name, 'ImagePath'))
    group = strings.add(_text(ql, name, 'Group'))
    # no dependencies: the list of strings that ends with an empty one, here that is the only one
    dependencies = strings.add('')
    strings.data += b'\x00\x00'
    # a program that runs as a service runs as the system when nothing says otherwise
    start_name = strings.add(_text(ql, name, 'ObjectName', 'LocalSystem' if kind & (SERVICE_WIN32_OWN_PROCESS | SERVICE_WIN32_SHARE_PROCESS) else ''))
    display = strings.add(_text(ql, name, 'DisplayName', name))

    needed = QUERY_SERVICE_CONFIG_SIZE + len(strings.data)

    ql.mem.write_ptr(params['pcbBytesNeeded'], needed, 4)

    if params['cbBufSize'] < needed:
        return set_last_error(ql, ERROR_INSUFFICIENT_BUFFER)

    ql.mem.write(params['lpServiceConfig'], struct.pack('<III4xQQI4xQQQ', kind, values.get('start', 3), values.get('errorcontrol', 1), binary, group,
                                                        values.get('tag', 0), dependencies, start_name, display))
    ql.mem.write(strings.start, strings.data)

    return 1


@winsdkapi(cc=MS64, params={
    'hService': HANDLE, 'dwServiceType': DWORD, 'dwStartType': DWORD, 'dwErrorControl': DWORD, 'lpBinaryPathName': LPCWSTR, 'lpLoadOrderGroup': LPCWSTR,
    'lpdwTagId': LPDWORD, 'lpDependencies': POINTER, 'lpServiceStartName': LPCWSTR, 'lpPassword': LPCWSTR, 'lpDisplayName': LPCWSTR
})
def hook_ChangeServiceConfigW(ql: Qiling, address: int, params):
    name = _service(ql, params['hService'])

    if name is None:
        return set_last_error(ql, ERROR_INVALID_HANDLE)

    values = _values(ql, name)
    kind, start, control = params['dwServiceType'], params['dwStartType'], params['dwErrorControl']

    # what the program leaves as it is
    kind = values.get('type', SERVICE_WIN32_OWN_PROCESS) if kind == SERVICE_NO_CHANGE else kind
    start = values.get('start', 3) if start == SERVICE_NO_CHANGE else start

    if not _validate(kind, start) or params['lpBinaryPathName'] == '':
        return set_last_error(ql, ERROR_INVALID_PARAMETER)

    regconf = ql.os.registry_manager.regconf
    key = regconf.canonical_key(_key(name)) or _key(name)

    def write(value: str, data, reg_type: str) -> None:
        regconf.write(key, value, REG_TYPES[reg_type], data)

    write('Type', kind, 'REG_DWORD')
    write('Start', start, 'REG_DWORD')

    if control != SERVICE_NO_CHANGE:
        write('ErrorControl', control, 'REG_DWORD')

    for value, option, reg_type in (('ImagePath', 'lpBinaryPathName', 'REG_EXPAND_SZ'), ('Group', 'lpLoadOrderGroup', 'REG_SZ'),
                                    ('ObjectName', 'lpServiceStartName', 'REG_SZ'), ('DisplayName', 'lpDisplayName', 'REG_SZ')):
        if params[option] is not None:
            write(value, params[option], reg_type)

    return 1


SERVICE_CONFIG_DESCRIPTION = 1
SERVICE_CONFIG_FAILURE_ACTIONS = 2

# SERVICE_FAILURE_ACTIONSW: reset period, reboot message, command, number of actions, the actions
SERVICE_FAILURE_ACTIONS_SIZE = 32


@winsdkapi(cc=MS64, params={'hService': HANDLE, 'dwInfoLevel': DWORD, 'lpInfo': POINTER})
def hook_ChangeServiceConfig2W(ql: Qiling, address: int, params):
    name = _service(ql, params['hService'])

    if name is None:
        return set_last_error(ql, ERROR_INVALID_HANDLE)

    level = params['dwInfoLevel']

    if level == SERVICE_CONFIG_DESCRIPTION:
        # SERVICE_DESCRIPTIONW: a pointer to the text, which is kept, or none to clear it
        text_ptr = ql.mem.read_ptr(params['lpInfo'], 8) if params['lpInfo'] else 0

        regconf = ql.os.registry_manager.regconf
        key = regconf.canonical_key(_key(name)) or _key(name)

        regconf.write(key, 'Description', REG_TYPES['REG_SZ'], ql.os.utils.read_wstring(text_ptr) if text_ptr else '')

    elif level != SERVICE_CONFIG_FAILURE_ACTIONS:
        return set_last_error(ql, ERROR_INVALID_LEVEL)

    # what a service does when it fails is not kept: nothing here makes one fail

    return 1


@winsdkapi(cc=MS64, params={'hService': HANDLE, 'dwInfoLevel': DWORD, 'lpBuffer': POINTER, 'cbBufSize': DWORD, 'pcbBytesNeeded': LPDWORD})
def hook_QueryServiceConfig2W(ql: Qiling, address: int, params):
    name = _service(ql, params['hService'])

    if name is None:
        return set_last_error(ql, ERROR_INVALID_HANDLE)

    level, buffer = params['dwInfoLevel'], params['lpBuffer']

    if level == SERVICE_CONFIG_DESCRIPTION:
        text = _wide(_text(ql, name, 'Description'))
        needed = 8 + len(text)

        ql.mem.write_ptr(params['pcbBytesNeeded'], needed, 4)

        if params['cbBufSize'] < needed:
            return set_last_error(ql, ERROR_INSUFFICIENT_BUFFER)

        # no description is a null pointer
        ql.mem.write_ptr(buffer, buffer + 8 if len(text) > 2 else 0, 8)
        ql.mem.write(buffer + 8, text)

        return 1

    if level == SERVICE_CONFIG_FAILURE_ACTIONS:
        ql.mem.write_ptr(params['pcbBytesNeeded'], SERVICE_FAILURE_ACTIONS_SIZE, 4)

        if params['cbBufSize'] < SERVICE_FAILURE_ACTIONS_SIZE:
            return set_last_error(ql, ERROR_INSUFFICIENT_BUFFER)

        ql.mem.write(buffer, b'\x00' * SERVICE_FAILURE_ACTIONS_SIZE)

        return 1

    return set_last_error(ql, ERROR_INVALID_LEVEL)


def _listed(ql: Qiling, kind_mask: int, state_mask: int) -> list:
    """The names of the services of the types and in the states that were asked for, as sorted as the registry has them"""

    manager = ql.os.registry_manager
    names = []

    for name in sorted(manager.subkey_names(SERVICES_KEY), key=str.casefold):
        values = _values(ql, name)

        # a key without a type is not a service
        if 'type' not in values or not values['type'] & kind_mask:
            continue

        active = name.casefold() in _services(ql)

        if (state_mask & SERVICE_ACTIVE and active) or (state_mask & SERVICE_INACTIVE and not active):
            names.append(name)

    return names


def _enumerate(ql: Qiling, params, record_size: int, status_size: int, extended: bool) -> int:
    """EnumServicesStatusW and its Ex: the array of records (name, display name, status) with the strings after it"""

    if _handle_of(ql, params['hSCManager'], NtScmHandle) is None:
        return set_last_error(ql, ERROR_INVALID_HANDLE)

    if extended and params['InfoLevel'] != SC_STATUS_PROCESS_INFO:
        return set_last_error(ql, ERROR_INVALID_LEVEL)

    names = _listed(ql, params['dwServiceType'], params['dwServiceState'])

    resume_ptr = params['lpResumeHandle']
    first = ql.mem.read_ptr(resume_ptr, 4) if resume_ptr else 0

    buffer, room = params['lpServices'], params['cbBufSize']
    names = names[first:]

    # what each record takes: the record, and its two strings; as many as there is room for are written, the rest has to be asked for again
    sizes = [record_size + len(_wide(name)) + len(_wide(_text(ql, name, 'DisplayName', name))) for name in names]
    fit, used = 0, 0

    for size in sizes:
        if used + size > room:
            break

        fit += 1
        used += size

    ql.mem.write_ptr(params['lpServicesReturned'], fit, 4)

    strings = _Strings(buffer + record_size * fit)

    for i, name in enumerate(names[:fit]):
        display = _text(ql, name, 'DisplayName', name)
        at = buffer + record_size * i

        ql.mem.write(at, struct.pack('<QQ', strings.add(name), strings.add(display)))
        _write_status(ql, at + 16, name)

        if extended:
            ql.mem.write(at + 16 + 28, b'\x00' * (status_size - 28))

    ql.mem.write(strings.start, strings.data)

    if fit < len(names):
        ql.mem.write_ptr(params['pcbBytesNeeded'], sum(sizes[fit:]), 4)

        if resume_ptr:
            ql.mem.write_ptr(resume_ptr, first + fit, 4)

        return set_last_error(ql, ERROR_MORE_DATA)

    ql.mem.write_ptr(params['pcbBytesNeeded'], 0, 4)

    if resume_ptr:
        ql.mem.write_ptr(resume_ptr, 0, 4)

    return 1


@winsdkapi(cc=MS64, params={
    'hSCManager': HANDLE, 'dwServiceType': DWORD, 'dwServiceState': DWORD, 'lpServices': POINTER, 'cbBufSize': DWORD, 'pcbBytesNeeded': LPDWORD,
    'lpServicesReturned': LPDWORD, 'lpResumeHandle': LPDWORD
})
def hook_EnumServicesStatusW(ql: Qiling, address: int, params):
    # ENUM_SERVICE_STATUSW: the name, the display name and a SERVICE_STATUS, 44 bytes that take 48
    return _enumerate(ql, params, 48, 28, False)


@winsdkapi(cc=MS64, params={
    'hSCManager': HANDLE, 'InfoLevel': DWORD, 'dwServiceType': DWORD, 'dwServiceState': DWORD, 'lpServices': POINTER, 'cbBufSize': DWORD,
    'pcbBytesNeeded': LPDWORD, 'lpServicesReturned': LPDWORD, 'lpResumeHandle': LPDWORD, 'pszGroupName': LPCWSTR
})
def hook_EnumServicesStatusExW(ql: Qiling, address: int, params):
    # ENUM_SERVICE_STATUS_PROCESSW: the name, the display name and a SERVICE_STATUS_PROCESS, 52 bytes that take 56
    return _enumerate(ql, params, 56, 36, True)


@winsdkapi(cc=MS64, params={'hSCObject': HANDLE})
def hook_CloseServiceHandle(ql: Qiling, address: int, params):
    value = params['hSCObject']

    if _handle_of(ql, value, (NtScmHandle, NtServiceHandle)) is None:
        return set_last_error(ql, ERROR_INVALID_HANDLE)

    ql.os.handle_manager.delete(value)

    return 1


# the functions of the manager by the name they are exported with
EMULATIONS = {
    'OpenSCManagerW'      : hook_OpenSCManagerW,
    'CreateServiceW'      : hook_CreateServiceW,
    'OpenServiceW'        : hook_OpenServiceW,
    'StartServiceW'       : hook_StartServiceW,
    'ControlService'      : hook_ControlService,
    'QueryServiceStatus'  : hook_QueryServiceStatus,
    'QueryServiceStatusEx': hook_QueryServiceStatusEx,
    'DeleteService'       : hook_DeleteService,
    'CloseServiceHandle'  : hook_CloseServiceHandle,
    'QueryServiceConfigW' : hook_QueryServiceConfigW,
    'ChangeServiceConfigW': hook_ChangeServiceConfigW,
    'EnumServicesStatusW' : hook_EnumServicesStatusW,
    'EnumServicesStatusExW': hook_EnumServicesStatusExW,
    'ChangeServiceConfig2W': hook_ChangeServiceConfig2W,
    'QueryServiceConfig2W': hook_QueryServiceConfig2W
}
