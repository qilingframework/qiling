#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""The service control manager, for programs that install and start services and drivers.

Wine's advapi32 and sechost talk to services.exe over RPC on named pipes, and nothing of that exists here, so the functions that
programs call (OpenSCManagerW, CreateServiceW, OpenServiceW, StartServiceW, ControlService, QueryServiceStatus[Ex], DeleteService,
CloseServiceHandle) are answered by the emulator: they take the place of the real functions through `WineApiHooks`.

A service is its key under HKLM\\System\\CurrentControlSet\\Services, with Type, Start, ErrorControl, ImagePath and the other values the
program gave, and whether it is running, which the emulator keeps. Starting a service only marks it running: the executable or the
kernel driver is not run. Nothing outside the emulator is touched.
"""

from qiling import Qiling
from qiling.os.windows.const import REG_TYPES
from qiling.os.windows.fncc import MS64, winsdkapi
from qiling.os.windows.api import DWORD, HANDLE, LPCWSTR, LPDWORD, POINTER
from qiling.os.windows.handle import Handle
from qiling.os.windows.ntthread import set_last_error

SERVICES_KEY = 'HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services'

# error codes
ERROR_INVALID_HANDLE = 6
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
    'CloseServiceHandle'  : hook_CloseServiceHandle
}
