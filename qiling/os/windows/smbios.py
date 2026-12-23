#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""The SMBIOS table of the machine (what GetSystemFirmwareTable('RSMB') gives): the structures of the firmware, the system, the board, the
processor and the memory, with their strings, as the firmware would have put them in memory (DMTF DSP0134, version 3.2).

Programs read it to know what the machine is, and the table says what the machine file says.
"""

import struct

from typing import List

from qiling.os.windows import cpuid
from qiling.os.windows.machine import Cpu, Machine

SMBIOS_MAJOR, SMBIOS_MINOR = 3, 2

# the type of structure that each is, and the handle that it is given
BIOS, SYSTEM, BOARD, PROCESSOR, MEMORY_DEVICE, END = 0, 1, 2, 4, 17, 127


class Strings:
    """The strings of a structure: asked for in the order that its fields name them, a field holds the number of its string (1 for the first, 0 for none)"""

    def __init__(self) -> None:
        self.items: List[str] = []

    def add(self, text: str) -> int:
        if not text:
            return 0

        self.items.append(text)

        return len(self.items)


def _structure(kind: int, handle: int, formatted: bytes, strings: Strings) -> bytes:
    """A structure: its header, the fields, and its strings, each ended by a null and the list by another"""

    text = b''.join(string.encode('ascii', 'replace') + b'\x00' for string in strings.items) or b'\x00'

    return struct.pack('<BBH', kind, 4 + len(formatted), handle) + formatted + text + b'\x00'


def table(machine: Machine, cpu: Cpu) -> bytes:
    """The structures of the SMBIOS of the machine"""

    bios = machine.bios
    structures = []

    # the BIOS: vendor, version, the segment where it starts, its date, its size (64 KB units, less one), what it supports, the extension of that, and its release
    s = Strings()
    structures.append(_structure(BIOS, 0, struct.pack('<BBHBBQHBBBB', s.add(bios.vendor), s.add(bios.version), 0xf000, s.add(bios.date), 0xff, 0x4b9, 0x0c, 1, 14, 0xff, 0xff), s))

    # the system: manufacturer, product, version, serial number, UUID, what wakes it up, the SKU and the family
    s = Strings()
    structures.append(_structure(SYSTEM, 1, struct.pack('<BBBB16sBBB', s.add(bios.manufacturer), s.add(bios.product), s.add('1.0'), s.add(bios.serial),
                                                         bytes.fromhex('4c4c4544004b4a10805a8d0534b13132'), 6, s.add(bios.product), s.add(bios.family)), s))

    # the board: manufacturer, product, version, serial number, asset tag, features, where in the chassis, the handle of the chassis, the type of board
    s = Strings()
    structures.append(_structure(BOARD, 2, struct.pack('<BBBBBBBHBB', s.add(bios.board_manufacturer), s.add(bios.board_product), s.add('A00'), s.add(bios.serial), 0, 1,
                                                       s.add('Part Component'), 0, 10, 0), s))

    # the processor: socket, type (central), family (the one that has its own field), manufacturer, ID (the signature and the features), version, voltage, clocks,
    # status, upgrade, cache handles, serial number, asset tag and part number, cores, cores that are enabled, threads, what it can do, and the family again
    signature, features = cpuid.signature(cpu.family, cpu.model, cpu.stepping), cpuid.native(1)[3]

    s = Strings()
    structures.append(_structure(PROCESSOR, 4, struct.pack('<BBBB8sBBHHHBBHHHBBBBBBHH', s.add('U3E1'), 3, 0xfe, s.add(cpu.vendor), struct.pack('<II', signature, features),
                                                           s.add(cpu.brand), 0x8c, 100, cpu.mhz, cpu.mhz, 0x41, 0x2b, 0xffff, 0xffff, 0xffff, s.add('To Be Filled By O.E.M.'),
                                                           s.add('UNKNOWN'), s.add('To Be Filled By O.E.M.'), cpu.cores, cpu.cores, cpu.threads, 0xfc, 0xcd if cpu.vendor == 'GenuineIntel' else 0x6b), s))

    # the memory: the array that it is in, its error handle, widths, size in MB, form factor (DIMM), set, locator and bank, type (DDR4), its details, speed and who made it
    s = Strings()
    structures.append(_structure(MEMORY_DEVICE, 17, struct.pack('<HHHHHBBBBBHHBBBB', 0x1000, 0xfffe, 64, 64, min(machine.memory.total_mb, 0x7fff), 9, 0, s.add('DIMM A'), s.add('BANK 0'),
                                                                 0x1a, 0x80, 2666, s.add('Samsung'), s.add('00000000'), s.add('Unknown'), s.add('M378A1K43CB2-CTD')), s))

    structures.append(_structure(END, 0xfeff, b'', Strings()))

    return b''.join(structures)


def raw(machine: Machine, cpu: Cpu) -> bytes:
    """RawSMBIOSData, what the RSMB table is: whether the old calling method was used, the version, the revision of the DMI, the length, and the table"""

    data = table(machine, cpu)

    return struct.pack('<BBBBI', 0, SMBIOS_MAJOR, SMBIOS_MINOR, 0, len(data)) + data
