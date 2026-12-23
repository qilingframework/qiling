#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""The machine that Wine mode runs on, as far as it is made up: the services that are running, registry values, and environment variables.

Programs look at the machine they run on (the services that are running, the version and the owner in the registry, the path), and
the emulator has to answer something. What it answers by default is a fixed set, a plain Windows 10 machine; this module lets you
say something else, in a JSON file that the `machine_file` entry of the `[WINE]` profile section names (see `examples/profiles/wine-machine.json`):

    {
      "services":     [ {"name": "EventLog", "display": "Windows Event Log", "type": "share", "start": "auto", "running": true} ],
      "add_services": [ {"name": "VBoxService", "display": "VirtualBox Guest Additions Service", "type": "own", "running": false} ],
      "registry":     { "HKLM\\\\SOFTWARE\\\\Vendor": { "Name": "text", "Count": 3, "Blob": {"type": "REG_BINARY", "hex": "0a0b"} } },
      "environment":  { "USERDOMAIN": "WORKGROUP" }
    }

`services` replaces the default set (an empty list means none), `add_services` adds to whichever set there is. Registry values are text
(REG_SZ), whole numbers (REG_DWORD) or `{"type": ..., "value": ...}` for the other types (`"hex"` for REG_BINARY); the root of a key is
HKLM or HKCU (or their long names). What is not in the file keeps its default, and anything that the file does not know is an error:
a misspelled entry would otherwise be ignored without a word.
"""

import json
import os

from dataclasses import dataclass, field
from typing import Any, Optional

from qiling.exception import QlErrorBase
from qiling.os.windows.const import REG_TYPES

SERVICE_TYPES = {'kernel': 0x1, 'filesys': 0x2, 'own': 0x10, 'share': 0x20}
START_TYPES = {'boot': 0, 'system': 1, 'auto': 2, 'demand': 3, 'disabled': 4}

ROOTS = {'hklm': 'HKEY_LOCAL_MACHINE', 'hkey_local_machine': 'HKEY_LOCAL_MACHINE', 'hkcu': 'HKEY_CURRENT_USER', 'hkey_current_user': 'HKEY_CURRENT_USER'}

KNOWN_KEYS = ('services', 'add_services', 'registry', 'environment')
SERVICE_KEYS = ('name', 'display', 'type', 'start', 'running', 'image')


@dataclass
class Service:
    name: str
    display: str = ''
    type: int = 0x20                # shares a process (SERVICE_WIN32_SHARE_PROCESS)
    start: int = 2                  # automatic
    running: bool = True
    image: str = ''

    @property
    def display_name(self) -> str:
        return self.display or self.name

    @property
    def image_path(self) -> str:
        return self.image or f'C:\\Windows\\System32\\svchost.exe -k {self.name}'


# the services that a Windows 10 machine is running once it is up, as a fixed set: enough for what a program that lists services expects to
# find, not a recording of any machine
DEFAULT_SERVICES = (
    Service('BFE', 'Base Filtering Engine'),
    Service('BrokerInfrastructure', 'Background Tasks Infrastructure Service'),
    Service('CryptSvc', 'Cryptographic Services'),
    Service('DcomLaunch', 'DCOM Server Process Launcher'),
    Service('Dhcp', 'DHCP Client'),
    Service('Dnscache', 'DNS Client'),
    Service('EventLog', 'Windows Event Log'),
    Service('LanmanWorkstation', 'Workstation'),
    Service('PlugPlay', 'Plug and Play', start=3),
    Service('Power', 'Power'),
    Service('ProfSvc', 'User Profile Service'),
    Service('RpcEptMapper', 'RPC Endpoint Mapper'),
    Service('RpcSs', 'Remote Procedure Call (RPC)'),
    Service('SamSs', 'Security Accounts Manager'),
    Service('Schedule', 'Task Scheduler'),
    Service('SENS', 'System Event Notification Service'),
    Service('Winmgmt', 'Windows Management Instrumentation')
)


@dataclass
class RegistryValue:
    type: str
    data: Any


@dataclass
class Machine:
    services: list = field(default_factory=lambda: list(DEFAULT_SERVICES))
    registry: dict = field(default_factory=dict)        # key (HKEY_...\\path) -> {value name -> RegistryValue}
    environment: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: str) -> 'Machine':
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
        except OSError as e:
            raise QlErrorBase(f'cannot read the machine file {path}: {e.strerror}') from e
        except json.JSONDecodeError as e:
            raise QlErrorBase(f'the machine file {path} is not JSON: {e}') from e

        try:
            return cls.from_dict(data)
        except ValueError as e:
            raise QlErrorBase(f'the machine file {path}: {e}') from e

    @classmethod
    def from_dict(cls, data: dict) -> 'Machine':
        """Build a machine from what the file holds; ValueError names what is wrong"""

        if not isinstance(data, dict):
            raise ValueError('it has to be an object')

        unknown = sorted(set(data) - set(KNOWN_KEYS))

        if unknown:
            raise ValueError(f'unknown entries: {", ".join(unknown)} (the ones there are: {", ".join(KNOWN_KEYS)})')

        machine = cls()

        if 'services' in data:
            machine.services = _services(data['services'], 'services')

        if 'add_services' in data:
            machine.services = machine.services + _services(data['add_services'], 'add_services')

        names = [service.name.casefold() for service in machine.services]

        if len(set(names)) != len(names):
            raise ValueError('a service is listed twice: ' + ', '.join(sorted({name for name in names if names.count(name) > 1})))

        machine.registry = _registry(data.get('registry', {}))

        environment = data.get('environment', {})

        if not isinstance(environment, dict) or not all(isinstance(key, str) and isinstance(value, (str, int)) for key, value in environment.items()):
            raise ValueError('"environment" has to map names to text')

        machine.environment = {key: str(value) for key, value in environment.items()}

        return machine


def machine_of(profile_path: Optional[str]) -> Machine:
    """The machine of a profile: the one that its file describes, or the default one"""

    return Machine.load(os.path.expanduser(profile_path)) if profile_path else Machine()


def _choice(value: Any, names: dict, what: str, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError(f'{where}: {what} has to be a number or one of {", ".join(names)}')

    if isinstance(value, int):
        return value

    if value.casefold() not in names:
        raise ValueError(f'{where}: {what} {value!r} is not one of {", ".join(names)}')

    return names[value.casefold()]


def _services(entries: Any, where: str) -> list:
    if not isinstance(entries, list):
        raise ValueError(f'"{where}" has to be a list')

    services = []

    for i, entry in enumerate(entries):
        here = f'{where}[{i}]'

        if not isinstance(entry, dict) or not isinstance(entry.get('name'), str) or not entry['name']:
            raise ValueError(f'{here}: a service has to be an object with a "name"')

        unknown = sorted(set(entry) - set(SERVICE_KEYS))

        if unknown:
            raise ValueError(f'{here}: unknown entries: {", ".join(unknown)} (the ones there are: {", ".join(SERVICE_KEYS)})')

        name = entry['name']

        if len(name) > 256 or '/' in name or '\\' in name:
            raise ValueError(f'{here}: {name!r} is not a name that a service can have')

        service = Service(name, entry.get('display', ''), image=entry.get('image', ''))

        if 'type' in entry:
            service.type = _choice(entry['type'], SERVICE_TYPES, 'the type', here)

            if service.type not in (0x1, 0x2, 0x10, 0x20):
                raise ValueError(f'{here}: the type {service.type} is not one of {", ".join(SERVICE_TYPES)}')

        if 'start' in entry:
            service.start = _choice(entry['start'], START_TYPES, 'the start type', here)

            if not 0 <= service.start <= 4:
                raise ValueError(f'{here}: the start type {service.start} is not between 0 and 4')

        if 'running' in entry:
            if not isinstance(entry['running'], bool):
                raise ValueError(f'{here}: "running" has to be true or false')

            service.running = entry['running']

        if not all(isinstance(value, str) for value in (service.display, service.image)):
            raise ValueError(f'{here}: "display" and "image" have to be text')

        services.append(service)

    return services


def _registry(keys: Any) -> dict:
    if not isinstance(keys, dict):
        raise ValueError('"registry" has to map keys to their values')

    registry = {}

    for key, values in keys.items():
        root, _, path = key.replace('/', '\\').partition('\\')

        if root.casefold() not in ROOTS or not path:
            raise ValueError(f'registry key {key!r}: it has to start with HKLM or HKCU and name a key below it')

        if not isinstance(values, dict):
            raise ValueError(f'registry key {key!r}: it has to map names of values to values')

        registry[f'{ROOTS[root.casefold()]}\\{path.strip(chr(92))}'] = {name: _registry_value(key, name, value) for name, value in values.items()}

    return registry


def _registry_value(key: str, name: str, value: Any) -> RegistryValue:
    here = f'registry value {key}\\{name}'

    if isinstance(value, bool):
        raise ValueError(f'{here}: it has to be text, a number, or an object with a "type"')

    if isinstance(value, str):
        return RegistryValue('REG_SZ', value)

    if isinstance(value, int):
        if not 0 <= value <= 0xffffffff:
            raise ValueError(f'{here}: a number has to fit 32 bits (use a REG_QWORD for others)')

        return RegistryValue('REG_DWORD', value)

    if not isinstance(value, dict) or 'type' not in value:
        raise ValueError(f'{here}: it has to be text, a number, or an object with a "type"')

    kind = value['type']

    if kind not in REG_TYPES or not isinstance(kind, str):
        raise ValueError(f'{here}: {kind!r} is not a type of registry value')

    if kind == 'REG_BINARY':
        try:
            bytes.fromhex(value.get('hex', ''))
        except (ValueError, TypeError) as e:
            raise ValueError(f'{here}: "hex" has to be hexadecimal digits') from e

        return RegistryValue(kind, value.get('hex', ''))

    if 'value' not in value:
        raise ValueError(f'{here}: a "value" is needed')

    data = value['value']

    if kind == 'REG_MULTI_SZ' and not (isinstance(data, list) and all(isinstance(item, str) for item in data)):
        raise ValueError(f'{here}: a REG_MULTI_SZ is a list of text')

    if kind in ('REG_DWORD', 'REG_QWORD') and (isinstance(data, bool) or not isinstance(data, int) or data < 0):
        raise ValueError(f'{here}: a {kind} is a whole number')

    if kind in ('REG_SZ', 'REG_EXPAND_SZ') and not isinstance(data, str):
        raise ValueError(f'{here}: a {kind} is text')

    return RegistryValue(kind, data)
