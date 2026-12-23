#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""The machine that Wine mode runs on, as far as it is made up: the processor, the memory, the firmware, the operating system, the disk
and the devices, the services that are running, registry values, and environment variables.

Programs look at the machine they run on, and the emulator has to answer something. What it answers by default is a plain desktop with
a Windows 10 on it; this module lets you say something else, in a JSON file that the `machine_file` entry of the `[WINE]` profile section
names (see `examples/scripts/wine-machine.example.json`):

    {
      "cpu":     {"vendor": "GenuineIntel", "brand": "Intel(R) Core(TM) i7-8700 CPU @ 3.20GHz", "family": 6, "model": 158, "stepping": 10,
                  "mhz": 3200, "cores": 6, "threads": 12},
      "memory":  {"total_mb": 16384},
      "bios":    {"vendor": "Dell Inc.", "version": "1.2.3", "date": "05/16/2022", "manufacturer": "Dell Inc.", "product": "OptiPlex 7090"},
      "os":      {"product_name": "Windows 10 Pro", "build": "19045", "owner": "Example User"},
      "volume":  {"label": "Windows", "serial": "1A2B3C4D", "size_gb": 237, "free_gb": 120},
      "devices": [ {"class": "DiskDrive", "name": "Samsung SSD 860 EVO 500GB", "hardware_id": "SCSI\\DiskSamsung_SSD_860_EVO_5001B6Q", "serial": "S3Z2NB0K"} ],
      "adapters": [ {"name": "Ethernet", "description": "Intel(R) Ethernet Connection (7) I219-V", "mac": "02:00:5e:10:00:01", "address": "192.168.1.50", "prefix": 24,
                     "gateway": "192.168.1.1", "dns": ["192.168.1.1"], "dhcp": true, "speed_mbps": 1000} ],
      "hosts": {"update.example.com": "203.0.113.7"},
      "servers": [ {"address": "203.0.113.7", "port": 80, "protocol": "tcp", "reply": "HTTP/1.0 200 OK\\r\\nContent-Length: 0\\r\\n\\r\\n"} ],
      "services":     [ {"name": "EventLog", "display": "Windows Event Log", "type": "share", "start": "auto", "running": true} ],
      "add_services": [ {"name": "VBoxService", "display": "VirtualBox Guest Additions Service", "type": "own", "running": false} ],
      "registry":     { "HKLM\\SOFTWARE\\Vendor": { "Name": "text", "Count": 3, "Blob": {"type": "REG_BINARY", "hex": "0a0b"} } },
      "environment":  { "USERDOMAIN": "WORKGROUP" }
    }

The processor is what CPUID, the system information and the registry say it is (`cpuid.py`); the memory is what the system information and
GlobalMemoryStatusEx say; the firmware is the registry values of the BIOS and the SMBIOS table; the operating system is the registry values
of the current version; the volume is what the file system says of the disk that the files are on; the devices are in the registry where
the plug and play manager keeps them (`Enum`, the classes, and for disks the SCSI map). All of it is made up: the defaults are a plain desktop
of invented names, not a recording of a machine.

`servers` makes up servers that answer what the program connects to or sends: each has a `port`, and optionally an `address` (default: any), a
`protocol` (tcp, udp or both), a `greeting` that it says when a client connects, a `reply` that it says to everything that is sent, and `echo` to send back what
was sent; text, or {"hex": "..."} for bytes. They are the other end of connections that would reach nothing, so that what a program sends is seen and it goes on
to the next step. `hosts` maps names to the addresses that they resolve to, for `gethostbyname`, `getaddrinfo` and the like: a name that is not there, and is not one of
the machine's own, does not resolve. The adapters are those that `ipconfig` and the network functions of programs list, besides the loopback that every machine has: the default is
one Ethernet adapter, and an empty list means none. None of it connects to anything.

`services` replaces the default set (an empty list means none), `add_services` adds to whichever set there is. Registry values are text
(REG_SZ), whole numbers (REG_DWORD) or `{"type": ..., "value": ...}` for the other types (`"hex"` for REG_BINARY); the root of a key is
HKLM or HKCU (or their long names); what `registry` says is the last word, over what the other sections make. What is not in the file keeps
its default, and anything that the file does not know is an error: a misspelled entry would otherwise be ignored without a word.
"""

import ipaddress
import json
import os
import re

from dataclasses import dataclass, field
from typing import Any, Optional

from qiling.exception import QlErrorBase
from qiling.os.windows.const import REG_TYPES

SERVICE_TYPES = {'kernel': 0x1, 'filesys': 0x2, 'own': 0x10, 'share': 0x20}
START_TYPES = {'boot': 0, 'system': 1, 'auto': 2, 'demand': 3, 'disabled': 4}

ROOTS = {'hklm': 'HKEY_LOCAL_MACHINE', 'hkey_local_machine': 'HKEY_LOCAL_MACHINE', 'hkcu': 'HKEY_CURRENT_USER', 'hkey_current_user': 'HKEY_CURRENT_USER'}

KNOWN_KEYS = ('cpu', 'memory', 'bios', 'os', 'volume', 'devices', 'add_devices', 'adapters', 'hosts', 'servers', 'services', 'add_services', 'registry', 'environment')
SERVER_KEYS = ('address', 'port', 'protocol', 'greeting', 'reply', 'echo')
ADAPTER_KEYS = ('name', 'description', 'mac', 'address', 'prefix', 'gateway', 'dns', 'dhcp', 'speed_mbps')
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
class Cpu:
    vendor: str = 'GenuineIntel'
    brand: str = 'Intel(R) Core(TM) i7-8700 CPU @ 3.20GHz'
    family: int = 6
    model: int = 158
    stepping: int = 10
    mhz: int = 3200
    cores: int = 0              # 0: as many as the processors of the profile
    threads: int = 0            # the logical processors; 0: as many as the cores

    @property
    def identifier(self) -> str:
        return f'Intel64 Family {self.family} Model {self.model} Stepping {self.stepping}' if self.vendor == 'GenuineIntel' \
            else f'AMD64 Family {self.family} Model {self.model} Stepping {self.stepping}'

    @property
    def revision(self) -> int:
        return (self.model << 8) | self.stepping


@dataclass
class Memory:
    total_mb: int = 4096


@dataclass
class Bios:
    vendor: str = 'Dell Inc.'
    version: str = '1.14.1'
    date: str = '05/16/2022'
    manufacturer: str = 'Dell Inc.'
    product: str = 'OptiPlex 7090'
    family: str = 'OptiPlex'
    serial: str = '4X2Y7M3'
    board_manufacturer: str = 'Dell Inc.'
    board_product: str = '0Y2K5D'


@dataclass
class OsInfo:
    product_name: str = 'Windows 10 Pro'
    edition: str = 'Professional'
    build: str = '19045'
    display_version: str = '22H2'
    owner: str = ''             # '': the user of the profile
    organization: str = ''
    install_date: int = 1640995200
    product_id: str = '00330-80000-00000-AA612'


@dataclass
class Volume:
    label: str = 'QILING'
    serial: int = 0x1234abcd
    size_gb: int = 25
    free_gb: int = 12


# the classes of device that can be told apart: the name, and the GUID that the plug and play manager has for the class
DEVICE_CLASSES = {
    'bluetooth'  : ('Bluetooth', '{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}'),
    'cdrom'      : ('CDROM', '{4d36e965-e325-11ce-b103-08002be2c10e}'),
    'diskdrive'  : ('DiskDrive', '{4d36e967-e325-11ce-b103-08002be2c10e}'),
    'display'    : ('Display', '{4d36e968-e325-11ce-b103-08002be2c10e}'),
    'hidclass'   : ('HIDClass', '{745a17a0-74d3-11d0-b6fe-00a0c90f57da}'),
    'keyboard'   : ('Keyboard', '{4d36e96b-e325-11ce-b103-08002be2c10e}'),
    'media'      : ('MEDIA', '{4d36e96c-e325-11ce-b103-08002be2c10e}'),
    'monitor'    : ('Monitor', '{4d36e96e-e325-11ce-b103-08002be2c10e}'),
    'mouse'      : ('Mouse', '{4d36e96f-e325-11ce-b103-08002be2c10e}'),
    'net'        : ('Net', '{4d36e972-e325-11ce-b103-08002be2c10e}'),
    'processor'  : ('Processor', '{50127dc3-0f36-415e-a6cc-4cb3be910b65}'),
    'scsiadapter': ('SCSIAdapter', '{4d36e97b-e325-11ce-b103-08002be2c10e}'),
    'system'     : ('System', '{4d36e97d-e325-11ce-b103-08002be2c10e}'),
    'usb'        : ('USB', '{36fc9e60-c465-11cf-8056-00805f9bc3d5}')
}

DEVICE_KEYS = ('class', 'name', 'hardware_id', 'manufacturer', 'service', 'instance', 'serial')


@dataclass
class Device:
    device_class: str           # a key of DEVICE_CLASSES
    name: str
    hardware_id: str            # enumerator\\device, as the plug and play manager has it (PCI\\VEN_8086&DEV_3E92...)
    manufacturer: str = ''
    service: str = ''
    instance: str = ''          # '': made from the position of the device
    serial: str = ''

    @property
    def class_name(self) -> str:
        return DEVICE_CLASSES[self.device_class][0]

    @property
    def class_guid(self) -> str:
        return DEVICE_CLASSES[self.device_class][1]


# a plain desktop: the devices that a program that asks which there are expects
DEFAULT_DEVICES = (
    Device('display', 'Intel(R) UHD Graphics 630', 'PCI\\VEN_8086&DEV_3E92&SUBSYS_08941028&REV_00', 'Intel Corporation', 'igfx'),
    Device('monitor', 'Generic PnP Monitor', 'MONITOR\\DEL40F0', '(Standard monitor types)', 'monitor'),
    Device('diskdrive', 'Samsung SSD 860 EVO 500GB', 'SCSI\\DiskSamsung_SSD_860_EVO_5001B6Q', '(Standard disk drives)', 'disk', serial='S3Z2NB0K123456A'),
    Device('net', 'Intel(R) Ethernet Connection (7) I219-V', 'PCI\\VEN_8086&DEV_15BC&SUBSYS_08941028&REV_10', 'Intel', 'e1dexpress'),
    Device('keyboard', 'HID Keyboard Device', 'HID\\VID_413C&PID_2113&REV_0111', '(Standard keyboards)', 'kbdhid'),
    Device('mouse', 'HID-compliant mouse', 'HID\\VID_046D&PID_C077&REV_7200', 'Microsoft', 'mouhid'),
)


@dataclass
class Adapter:
    """A network adapter, with the IPv4 address that it has"""

    name: str = 'Ethernet'
    description: str = 'Intel(R) Ethernet Connection (7) I219-V'
    mac: str = '02:00:5e:10:00:01'
    address: str = '192.168.1.50'
    prefix: int = 24
    gateway: str = '192.168.1.1'
    dns: tuple = ('192.168.1.1',)
    dhcp: bool = True
    speed_mbps: int = 1000


@dataclass
class ServerSpec:
    """A made-up server, which answers connections or datagrams to an address and a port"""

    port: int
    address: str = '0.0.0.0'        # every address
    protocol: str = 'both'          # tcp, udp or both
    greeting: bytes = b''
    reply: bytes = b''
    echo: bool = False


@dataclass
class Machine:
    cpu: Cpu = field(default_factory=Cpu)
    memory: Memory = field(default_factory=Memory)
    bios: Bios = field(default_factory=Bios)
    os: OsInfo = field(default_factory=OsInfo)
    volume: Volume = field(default_factory=Volume)
    devices: list = field(default_factory=lambda: list(DEFAULT_DEVICES))
    adapters: list = field(default_factory=lambda: [Adapter()])        # besides the loopback, which every machine has
    servers: list = field(default_factory=list)                        # made-up servers that answer what the program connects to
    hosts: dict = field(default_factory=dict)                          # name (lower case) -> IPv4 address that the name resolves to, besides the machine's own names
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

        for name, kind, rules in (('cpu', Cpu, CPU_RULES), ('memory', Memory, MEMORY_RULES), ('bios', Bios, BIOS_RULES), ('os', OsInfo, OS_RULES), ('volume', Volume, VOLUME_RULES)):
            if name in data:
                setattr(machine, name, _section(kind, data[name], name, rules))

        if machine.cpu.cores and machine.cpu.threads and machine.cpu.threads < machine.cpu.cores:
            raise ValueError('cpu: the threads (logical processors) cannot be fewer than the cores')

        if 'devices' in data:
            machine.devices = _devices(data['devices'], 'devices')

        if 'add_devices' in data:
            machine.devices = machine.devices + _devices(data['add_devices'], 'add_devices')

        if 'adapters' in data:
            machine.adapters = _adapters(data['adapters'], 'adapters')

        if 'hosts' in data:
            machine.hosts = _hosts(data['hosts'])

        if 'servers' in data:
            machine.servers = _servers(data['servers'])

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

    def processors(self, in_profile: int) -> Cpu:
        """The processor with its cores and logical processors counted: those of the file, or else the processors that the profile says"""

        cpu = Cpu(**{**self.cpu.__dict__})
        cpu.cores = cpu.cores or cpu.threads or in_profile
        cpu.threads = cpu.threads or cpu.cores

        return cpu


def current(ql) -> tuple:
    """The machine of a process, and its processor with the processors counted: those of Wine mode, or else the default ones"""

    machine = getattr(ql.os, 'machine', None)

    if machine is None:
        machine = Machine()

    return machine, machine.processors(ql.os.profile.getint('HARDWARE', 'number_processors'))


def machine_of(profile_path: Optional[str]) -> Machine:
    """The machine of a profile: the one that its file describes, or the default one"""

    return Machine.load(os.path.expanduser(profile_path)) if profile_path else Machine()


def _text(limit: int = 256, allow_empty: bool = True):
    def check(value: Any, where: str) -> str:
        if not isinstance(value, str) or len(value) > limit or (not value and not allow_empty):
            raise ValueError(f'{where}: it has to be text of at most {limit} characters' + ('' if allow_empty else ', and not empty'))

        return value

    return check


def _number(low: int, high: int):
    def check(value: Any, where: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ValueError(f'{where}: it has to be a whole number from {low} to {high}')

        return value

    return check


def _one_of(*names: str):
    def check(value: Any, where: str) -> str:
        if value not in names:
            raise ValueError(f'{where}: {value!r} is not one of {", ".join(names)}')

        return value

    return check


def _serial(value: Any, where: str) -> int:
    """A serial number of a volume: a number, or its hexadecimal digits"""

    try:
        number = int(value, 16) if isinstance(value, str) else value

        if isinstance(number, bool) or not isinstance(number, int) or not 0 <= number <= 0xffffffff:
            raise ValueError

        return number
    except ValueError:
        raise ValueError(f'{where}: it has to be 32 bits, as a number or as hexadecimal digits') from None


CPU_RULES = {
    'vendor': _one_of('GenuineIntel', 'AuthenticAMD'), 'brand': _text(48, False), 'family': _number(0, 0xff), 'model': _number(0, 0xff), 'stepping': _number(0, 15),
    'mhz': _number(100, 10000), 'cores': _number(1, 64), 'threads': _number(1, 64)
}
MEMORY_RULES = {'total_mb': _number(256, 4 * 1024 * 1024)}
BIOS_RULES = {key: _text(64) for key in ('vendor', 'version', 'date', 'manufacturer', 'product', 'family', 'serial', 'board_manufacturer', 'board_product')}
OS_RULES = {'product_name': _text(), 'edition': _text(), 'build': _text(16), 'display_version': _text(16), 'owner': _text(), 'organization': _text(), 'install_date': _number(0, 0xffffffff),
            'product_id': _text(32)}
VOLUME_RULES = {'label': _text(32), 'serial': _serial, 'size_gb': _number(1, 1 << 20), 'free_gb': _number(0, 1 << 20)}


def _section(kind: type, data: Any, where: str, rules: dict):
    """A section of the file: an object with the entries that its rules know, each checked"""

    if not isinstance(data, dict):
        raise ValueError(f'"{where}" has to be an object')

    unknown = sorted(set(data) - set(rules))

    if unknown:
        raise ValueError(f'{where}: unknown entries: {", ".join(unknown)} (the ones there are: {", ".join(rules)})')

    section = kind(**{key: rules[key](value, f'{where}.{key}') for key, value in data.items()})

    if kind is Volume and section.free_gb > section.size_gb:
        raise ValueError('volume: there is more free than there is room')

    return section


def _devices(entries: Any, where: str) -> list:
    if not isinstance(entries, list):
        raise ValueError(f'"{where}" has to be a list')

    devices = []

    for i, entry in enumerate(entries):
        here = f'{where}[{i}]'

        if not isinstance(entry, dict) or not all(key in entry for key in ('class', 'name', 'hardware_id')):
            raise ValueError(f'{here}: a device has to be an object with a "class", a "name" and a "hardware_id"')

        unknown = sorted(set(entry) - set(DEVICE_KEYS))

        if unknown:
            raise ValueError(f'{here}: unknown entries: {", ".join(unknown)} (the ones there are: {", ".join(DEVICE_KEYS)})')

        kind = str(entry['class']).casefold()

        if kind not in DEVICE_CLASSES:
            raise ValueError(f'{here}: {entry["class"]!r} is not a class of device ({", ".join(name for name, _ in DEVICE_CLASSES.values())})')

        hardware_id = _text(200, False)(entry['hardware_id'], f'{here}.hardware_id')
        enumerator, _, device_id = hardware_id.partition('\\')

        if not enumerator or not device_id or '\\' in device_id:
            raise ValueError(f'{here}.hardware_id: it has to be an enumerator and a device, as in PCI\\VEN_8086&DEV_3E92')

        devices.append(Device(kind, _text(128, False)(entry['name'], f'{here}.name'), hardware_id,
                              *(_text(128)(entry.get(key, ''), f'{here}.{key}') for key in ('manufacturer', 'service', 'instance', 'serial'))))

    return devices


def _address(value: Any, where: str) -> str:
    try:
        return str(ipaddress.IPv4Address(value))
    except (ValueError, TypeError):
        raise ValueError(f'{where}: it has to be an IPv4 address, as in 192.168.1.50') from None


def _mac(value: Any, where: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r'([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}', value) is None:
        raise ValueError(f'{where}: it has to be a hardware address, as in 02:00:5e:10:00:01')

    return value.replace('-', ':').lower()


def _payload(value: Any, where: str) -> bytes:
    """What a server says: text, or {"hex": "..."} for bytes"""

    if isinstance(value, str):
        return value.encode('utf-8')

    if isinstance(value, dict) and set(value) == {'hex'} and isinstance(value['hex'], str):
        try:
            return bytes.fromhex(value['hex'])
        except ValueError:
            pass

    raise ValueError(f'{where}: it has to be text or {{"hex": "0a0b"}}')


def _servers(entries: Any) -> list:
    if not isinstance(entries, list):
        raise ValueError('"servers" has to be a list')

    servers = []

    for i, entry in enumerate(entries):
        here = f'servers[{i}]'

        if not isinstance(entry, dict) or 'port' not in entry:
            raise ValueError(f'{here}: a server has to be an object with a "port"')

        unknown = sorted(set(entry) - set(SERVER_KEYS))

        if unknown:
            raise ValueError(f'{here}: unknown entries: {", ".join(unknown)} (the ones there are: {", ".join(SERVER_KEYS)})')

        spec = ServerSpec(_number(1, 65535)(entry['port'], f'{here}.port'))

        if 'address' in entry:
            spec.address = _address(entry['address'], f'{here}.address')

        if 'protocol' in entry:
            spec.protocol = _one_of('tcp', 'udp', 'both')(entry['protocol'], f'{here}.protocol')

        for key in ('greeting', 'reply'):
            if key in entry:
                setattr(spec, key, _payload(entry[key], f'{here}.{key}'))

        if 'echo' in entry:
            if not isinstance(entry['echo'], bool):
                raise ValueError(f'{here}.echo: it has to be true or false')

            spec.echo = entry['echo']

        if spec.protocol == 'udp' and spec.greeting:
            raise ValueError(f'{here}.greeting: a datagram server has nobody to greet')

        servers.append(spec)

    keys = [(spec.address, spec.port, spec.protocol) for spec in servers]

    if len(set(keys)) != len(keys):
        raise ValueError('servers: a server is listed twice for the same address, port and protocol')

    return servers


def _hosts(entries: Any) -> dict:
    if not isinstance(entries, dict):
        raise ValueError('"hosts" has to map names to addresses')

    hosts = {}

    for name, address in entries.items():
        if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9]([A-Za-z0-9_.-]{0,251}[A-Za-z0-9])?', name):
            raise ValueError(f'hosts: {name!r} is not a host name')

        hosts[name.casefold()] = _address(address, f'hosts.{name}')

    return hosts


def _adapters(entries: Any, where: str) -> list:
    if not isinstance(entries, list):
        raise ValueError(f'"{where}" has to be a list')

    adapters = []

    for i, entry in enumerate(entries):
        here = f'{where}[{i}]'

        if not isinstance(entry, dict):
            raise ValueError(f'{here}: an adapter has to be an object')

        unknown = sorted(set(entry) - set(ADAPTER_KEYS))

        if unknown:
            raise ValueError(f'{here}: unknown entries: {", ".join(unknown)} (the ones there are: {", ".join(ADAPTER_KEYS)})')

        adapter = Adapter(**{'mac': f'02:00:5e:10:00:{i + 1:02x}'})

        for key, check in (('name', _text(64, False)), ('description', _text(128, False)), ('mac', _mac), ('address', _address), ('prefix', _number(1, 32)),
                           ('gateway', lambda value, at: '' if value == '' else _address(value, at)), ('speed_mbps', _number(1, 1_000_000))):
            if key in entry:
                setattr(adapter, key, check(entry[key], f'{here}.{key}'))

        if 'dns' in entry:
            servers = entry['dns'] if isinstance(entry['dns'], list) else [entry['dns']]
            adapter.dns = tuple(_address(server, f'{here}.dns') for server in servers)

        if 'dhcp' in entry:
            if not isinstance(entry['dhcp'], bool):
                raise ValueError(f'{here}.dhcp: it has to be true or false')

            adapter.dhcp = entry['dhcp']

        adapters.append(adapter)

    names = [adapter.name.casefold() for adapter in adapters]

    if len(set(names)) != len(names):
        raise ValueError(f'{where}: an adapter is listed twice')

    return adapters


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
