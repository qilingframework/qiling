#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""NT syscalls that report on the system, the process and its token, and on volumes:
NtQueryVolumeInformationFile, NtQuerySystemInformation, NtQueryInformationToken, NtQueryInformationProcess
and NtSetInformationProcess.

Only the information classes that ntdll asks for while it starts a process are answered. A class that is
known but not answered gets STATUS_NOT_IMPLEMENTED, so that it shows up as the next thing to implement.
"""

import os
import struct
import time

from typing import Optional

import pefile

from qiling import Qiling
from qiling.os.windows import smbios, structs
from qiling.os.windows.const import (
    FILETIME_UNIX_EPOCH,
    STATUS_BUFFER_TOO_SMALL,
    STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER,
    STATUS_NOT_IMPLEMENTED,
    STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_PENDING,
    STATUS_SUCCESS
)
from qiling.os.windows.handle import Handle
from qiling.os.windows.machine import current
from qiling.os.windows.ntfile import NtFile, set_io_status
from qiling.os.windows.nthandles import is_current_process, lookup_handle
from qiling.os.windows.ntsyscall import NtSyscallArgs, PythonBackend

# FS_INFORMATION_CLASS: the ones that exist are 1 to 11
FILE_FS_VOLUME_INFORMATION = 1
FILE_FS_SIZE_INFORMATION = 3
FILE_FS_DEVICE_INFORMATION = 4
FILE_FS_ATTRIBUTE_INFORMATION = 5
FILE_FS_FULL_SIZE_INFORMATION = 7
FILE_FS_INFORMATION_CLASSES = range(1, 12)

# the volume of the rootfs is the one disk of the machine, of the size and with the amount free that it says: what the host has says nothing about
# the emulated machine
BYTES_PER_SECTOR = 512
SECTORS_PER_UNIT = 8

FILE_CASE_PRESERVED_NAMES = 0x2
FILE_UNICODE_ON_DISK = 0x4
FILE_FILE_COMPRESSION = 0x10
FILE_NAMED_STREAMS = 0x40000

FILE_DEVICE_DISK       = 7
FILE_DEVICE_IS_MOUNTED = 0x20

# SYSTEM_INFORMATION_CLASS
SYSTEM_BASIC_INFORMATION = 0
SYSTEM_CPU_INFORMATION = 1
SYSTEM_PERFORMANCE_INFORMATION = 2
SYSTEM_FIRMWARE_TABLE_INFORMATION = 76
SYSTEM_TIME_OF_DAY_INFORMATION = 3
SYSTEM_DYNAMIC_TIME_ZONE_INFORMATION = 102

# a class that only Wine knows
SYSTEM_WINE_VERSION_INFORMATION = 1000

# SYSTEM_PERFORMANCE_INFORMATION: 0x138 bytes, of which the pages that are available, committed, the limit of committing and its peak are at 0x2c
SYSTEM_PERFORMANCE_INFORMATION_SIZE = 0x138

# SYSTEM_BASIC_INFORMATION as Wine lays it out: reserved, timer resolution (100ns), page size, physical pages, lowest and highest
# page, allocation granularity, lowest and highest user address, the processors that can be used, how many there are
SYSTEM_BASIC_INFORMATION_FORMAT = '<IIIIIIQQQQB7x'
PAGE_SIZE = 0x1000

# SYSTEM_CPU_INFORMATION: architecture (PROCESSOR_ARCHITECTURE_AMD64), level, revision, processors, feature bits (TSC, CMOV,
# CX8, MMX, X86, FXSR, SSE, SSE2: the ones that Unicorn's CPU has for sure; no XSAVE, which it does not run)
SYSTEM_CPU_INFORMATION_FORMAT = '<HHHHI'
PROCESSOR_ARCHITECTURE_AMD64 = 9
CPU_FEATURES = 0x2 | 0x8 | 0x80 | 0x100 | 0x200 | 0x800 | 0x2000 | 0x10000

# RTL_DYNAMIC_TIME_ZONE_INFORMATION: bias, standard name and date and bias, daylight name and date and bias, the name of
# the key of the zone, whether dynamic daylight saving is disabled
TIME_ZONE_INFORMATION_FORMAT = '<i64s16si64s16si256sB3x'

# the SMBIOS provider ('RSMB') of the firmware tables, and what can be asked of it
PROVIDER_RSMB = 0x52534d42
FIRMWARE_TABLE_ENUMERATE = 0
FIRMWARE_TABLE_GET = 1

# TOKEN_INFORMATION_CLASS
TOKEN_USER            = 1
TOKEN_GROUPS          = 2
TOKEN_PRIVILEGES      = 3
TOKEN_OWNER           = 4
TOKEN_PRIMARY_GROUP   = 5
TOKEN_TYPE            = 8
TOKEN_SESSION_ID      = 12
TOKEN_INTEGRITY_LEVEL = 25
TOKEN_ELEVATION_TYPE  = 18
TOKEN_ELEVATION       = 20

TOKEN_ELEVATION_TYPE_FULL = 2

TOKEN_PRIMARY = 1

# the groups of the user, with their attributes (SE_GROUP_MANDATORY | ENABLED_BY_DEFAULT | ENABLED, and OWNER for the administrators), and
# the privileges that an administrator has under UAC: only the change notification is enabled
SE_GROUP_DEFAULT = 0x7
SE_GROUP_OWNER_DEFAULT = 0xf
SE_GROUP_LOGON_ID = 0xc0000000
TOKEN_GROUP_SIDS = (
    ('S-1-1-0', SE_GROUP_DEFAULT),          # Everyone
    ('S-1-5-32-544', SE_GROUP_OWNER_DEFAULT),   # Administrators
    ('S-1-5-32-545', SE_GROUP_DEFAULT),     # Users
    ('S-1-5-4', SE_GROUP_DEFAULT),          # INTERACTIVE
    ('S-1-5-11', SE_GROUP_DEFAULT),         # Authenticated Users
    ('S-1-5-5-0-1000001', SE_GROUP_LOGON_ID | SE_GROUP_DEFAULT),     # the logon session
)
TOKEN_PRIVILEGE_LUIDS = ((23, 0x3), (19, 0), (25, 0), (33, 0), (34, 0), (20, 0))     # change notify, shutdown, undock, working set, time zone, debug
HIGH_INTEGRITY_SID = 'S-1-16-12288'
SE_GROUP_INTEGRITY = 0x60
DOMAIN_USERS_RID = 513

# the pseudo handles of the token of the process, of the thread and of the thread falling back to the process
PSEUDO_TOKEN_HANDLES = (0xfffffffffffffffc, 0xfffffffffffffffb, 0xfffffffffffffffa)

# PROCESSINFOCLASS
PROCESS_BASIC_INFORMATION = 0
PROCESS_VM_COUNTERS       = 3
PROCESS_DEBUG_PORT        = 7
PROCESS_EXECUTE_FLAGS     = 34
PROCESS_IMAGE_INFORMATION = 37

SECTION_IMAGE_INFORMATION_SIZE = 0x40


def _units(ql: Qiling) -> tuple:
    """The allocation units that the volume has, and those that are free"""

    volume = current(ql)[0].volume
    unit = BYTES_PER_SECTOR * SECTORS_PER_UNIT

    return volume.size_gb * (1 << 30) // unit, volume.free_gb * (1 << 30) // unit


def query_volume_information_file(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryVolumeInformationFile(HANDLE File, PIO_STATUS_BLOCK IoStatusBlock, PVOID FsInformation, ULONG Length, FS_INFORMATION_CLASS Class)"""

    iosb, buffer, length, info_class = args[1], args[2], args[3] & 0xffffffff, args[4] & 0xffffffff

    handle = lookup_handle(ql, args[0])

    if handle is None:
        return set_io_status(ql, iosb, STATUS_INVALID_HANDLE)

    if not isinstance(handle.obj, NtFile):
        return set_io_status(ql, iosb, STATUS_OBJECT_TYPE_MISMATCH)

    if info_class == FILE_FS_DEVICE_INFORMATION:
        # every file of the rootfs is on the same, mounted, disk
        data = struct.pack('<II', FILE_DEVICE_DISK, FILE_DEVICE_IS_MOUNTED)

    elif info_class == FILE_FS_VOLUME_INFORMATION:
        volume = current(ql)[0].volume
        label = volume.label.encode('utf-16le')

        # creation time, serial number, length of the label, whether it supports objects, and the label
        data = struct.pack('<QIIBx', 0, volume.serial, len(label), 0) + label

    elif info_class == FILE_FS_SIZE_INFORMATION:
        total, free = _units(ql)
        data = struct.pack('<QQII', total, free, SECTORS_PER_UNIT, BYTES_PER_SECTOR)

    elif info_class == FILE_FS_FULL_SIZE_INFORMATION:
        total, free = _units(ql)
        data = struct.pack('<QQQII', total, free, free, SECTORS_PER_UNIT, BYTES_PER_SECTOR)

    elif info_class == FILE_FS_ATTRIBUTE_INFORMATION:
        name = 'NTFS'.encode('utf-16le')

        data = struct.pack('<III', FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK, 255, len(name)) + name

    elif info_class in FILE_FS_INFORMATION_CLASSES:
        return set_io_status(ql, iosb, STATUS_NOT_IMPLEMENTED)

    else:
        return set_io_status(ql, iosb, STATUS_INVALID_INFO_CLASS)

    if length < len(data):
        return set_io_status(ql, iosb, STATUS_INFO_LENGTH_MISMATCH)

    ql.mem.write(buffer, data)

    return set_io_status(ql, iosb, STATUS_SUCCESS, len(data))


def query_system_information(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQuerySystemInformation(SYSTEM_INFORMATION_CLASS Class, PVOID Information, ULONG Length, PULONG ReturnLength)"""

    info_class, buffer, length, return_length = args[0] & 0xffffffff, args[1], args[2] & 0xffffffff, args[3]

    # this is what a Windows system answers to a class it has never heard of
    if info_class == SYSTEM_WINE_VERSION_INFORMATION:
        return STATUS_INVALID_INFO_CLASS

    machine, cpu = current(ql)
    pages = machine.memory.total_mb * (1 << 20) // PAGE_SIZE

    if info_class == SYSTEM_BASIC_INFORMATION:
        data = struct.pack(SYSTEM_BASIC_INFORMATION_FORMAT, 0, 156250, PAGE_SIZE, pages, 1, pages - 1, 0x10000,
                           0x10000, 0x7ffffffeffff, (1 << cpu.threads) - 1, cpu.threads)

    elif info_class == SYSTEM_CPU_INFORMATION:
        data = struct.pack(SYSTEM_CPU_INFORMATION_FORMAT, PROCESSOR_ARCHITECTURE_AMD64, cpu.family, cpu.revision, cpu.threads, CPU_FEATURES)

    elif info_class == SYSTEM_PERFORMANCE_INFORMATION:
        # most of the counters are not kept; what programs ask this for is the memory: what is free, what is committed and what can be
        data = bytearray(SYSTEM_PERFORMANCE_INFORMATION_SIZE)
        struct.pack_into('<IIII', data, 0x2c, pages * 6 // 10, pages * 3 // 10, pages + pages // 2, pages * 4 // 10)

        data = bytes(data)

    elif info_class == SYSTEM_FIRMWARE_TABLE_INFORMATION:
        return _query_firmware_table(ql, buffer, length, return_length, machine, cpu)

    elif info_class == SYSTEM_TIME_OF_DAY_INFORMATION:
        now = FILETIME_UNIX_EPOCH + time.time_ns() // 100

        # boot time (an hour ago), current time, the bias of the zone (UTC), zone id (not in daylight saving), reserved, boot time and sleep time biases
        data = struct.pack('<QQqII QQ', now - 3600 * 10_000_000, now, 0, 1, 0, 0, 0)

    elif info_class == SYSTEM_DYNAMIC_TIME_ZONE_INFORMATION:
        # the machine runs on UTC, with no daylight saving
        utc = 'UTC'.encode('utf-16le')
        data = struct.pack(TIME_ZONE_INFORMATION_FORMAT, 0, utc, b'', 0, utc, b'', 0, utc, 0)

    else:
        ql.log.warning(f'system information class {info_class} is not implemented')

        return STATUS_NOT_IMPLEMENTED

    if return_length:
        ql.mem.write_ptr(return_length, len(data), 4)

    if length < len(data):
        return STATUS_INFO_LENGTH_MISMATCH

    ql.mem.write(buffer, data)

    return STATUS_SUCCESS


def _query_firmware_table(ql: Qiling, buffer: int, length: int, return_length: int, machine, cpu) -> int:
    """SYSTEM_FIRMWARE_TABLE_INFORMATION: the provider, what to do (list the tables or get one), the table, and the room that there is for it; the SMBIOS (RSMB) is the
    table there is"""

    if length < 16:
        return STATUS_INFO_LENGTH_MISMATCH

    provider, action, table_id = struct.unpack('<III', bytes(ql.mem.read(buffer, 12)))

    if provider != PROVIDER_RSMB:
        return STATUS_NOT_IMPLEMENTED

    if action == FIRMWARE_TABLE_ENUMERATE:
        data = struct.pack('<I', 0)
    elif action == FIRMWARE_TABLE_GET:
        data = smbios.raw(machine, cpu)
    else:
        return STATUS_INVALID_PARAMETER

    # the length of what there is goes in the header, whether it fits or not
    ql.mem.write_ptr(buffer + 12, len(data), 4)

    if return_length:
        ql.mem.write_ptr(return_length, 16 + len(data), 4)

    if length < 16 + len(data):
        return STATUS_BUFFER_TOO_SMALL

    ql.mem.write(buffer + 16, data)

    return STATUS_SUCCESS


def _sid(text: str) -> bytes:
    """The binary form of a SID written as S-<revision>-<authority>-<subauthority>..."""

    revision, authority, *subauthorities = (int(part) for part in text.split('-')[1:])

    return struct.pack('>BB', revision, len(subauthorities)) + authority.to_bytes(6, 'big') + b''.join(struct.pack('<I', value) for value in subauthorities)


class NtToken:
    """What a handle to the token of the process refers to: there is one token, that of the user of the profile"""


def _open_process_token(ql: Qiling, process: int, access: int, pointer: int) -> int:
    if not is_current_process(ql, process):
        return STATUS_INVALID_HANDLE

    handle = Handle(obj=NtToken(), permissions=access & 0xffffffff)
    ql.os.handle_manager.append(handle)

    ql.mem.write_ptr(pointer, handle.id, 8)

    return STATUS_SUCCESS


def open_process_token(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtOpenProcessToken(HANDLE Process, ACCESS_MASK Access, PHANDLE Token)"""

    return _open_process_token(ql, args[0], args[1], args[2])


def open_process_token_ex(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtOpenProcessTokenEx(HANDLE Process, ACCESS_MASK Access, ULONG Attributes, PHANDLE Token)"""

    return _open_process_token(ql, args[0], args[1], args[3])


def query_information_token(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryInformationToken(HANDLE Token, TOKEN_INFORMATION_CLASS Class, PVOID Information, ULONG Length, PULONG ReturnLength)"""

    handle = lookup_handle(ql, args[0])

    if args[0] not in PSEUDO_TOKEN_HANDLES and not (handle and isinstance(handle.obj, NtToken)):
        return STATUS_INVALID_HANDLE

    info_class, buffer, length, return_length = args[1] & 0xffffffff, args[2], args[3] & 0xffffffff, args[4]

    user = ql.os.profile.get('USER', 'sid')

    if info_class == TOKEN_USER:
        # TOKEN_USER: a pointer to the SID, its attributes, and the SID right after
        data = struct.pack('<QI4x', buffer + 16, 0) + _sid(user)

    elif info_class == TOKEN_GROUPS:
        # the count, and for each group a pointer to its SID and its attributes, with the SIDs after them
        groups = [(_sid(sid), attributes) for sid, attributes in TOKEN_GROUP_SIDS]
        at = buffer + 8 + 16 * len(groups)
        header, sids = struct.pack('<I4x', len(groups)), b''

        for sid, attributes in groups:
            header += struct.pack('<QI4x', at + len(sids), attributes)
            sids += sid

        data = header + sids

    elif info_class == TOKEN_PRIVILEGES:
        data = struct.pack('<I', len(TOKEN_PRIVILEGE_LUIDS)) + b''.join(struct.pack('<QI', luid, attributes) for luid, attributes in TOKEN_PRIVILEGE_LUIDS)

    elif info_class == TOKEN_OWNER:
        data = struct.pack('<Q', buffer + 8) + _sid(user)

    elif info_class == TOKEN_PRIMARY_GROUP:
        # the group of the users of the domain of the user
        data = struct.pack('<Q', buffer + 8) + _sid(f'{user.rsplit("-", 1)[0]}-{DOMAIN_USERS_RID}')

    elif info_class == TOKEN_TYPE:
        data = struct.pack('<I', TOKEN_PRIMARY)

    elif info_class == TOKEN_SESSION_ID:
        data = struct.pack('<I', 1)

    elif info_class == TOKEN_INTEGRITY_LEVEL:
        data = struct.pack('<QI4x', buffer + 16, SE_GROUP_INTEGRITY) + _sid(HIGH_INTEGRITY_SID)

    elif info_class == TOKEN_ELEVATION_TYPE:
        data = struct.pack('<I', TOKEN_ELEVATION_TYPE_FULL)

    elif info_class == TOKEN_ELEVATION:
        data = struct.pack('<I', 1)

    else:
        return STATUS_INVALID_INFO_CLASS

    if return_length:
        ql.mem.write_ptr(return_length, len(data), 4)

    if length < len(data):
        return STATUS_BUFFER_TOO_SMALL

    ql.mem.write(buffer, data)

    return STATUS_SUCCESS


def image_information(path: str, base: Optional[int] = None) -> bytes:
    """SECTION_IMAGE_INFORMATION of a PE file; the entry point is that of `base`, by default the preferred one"""

    pe = pefile.PE(path, fast_load=True)
    optional = pe.OPTIONAL_HEADER

    if base is None:
        base = optional.ImageBase

    return struct.pack(
        '<QI4xQQIHHHHHHHBBIII',
        base + optional.AddressOfEntryPoint,
        0,
        optional.SizeOfStackReserve,
        optional.SizeOfStackCommit,
        optional.Subsystem,
        optional.MinorSubsystemVersion,
        optional.MajorSubsystemVersion,
        optional.MajorOperatingSystemVersion,
        optional.MinorOperatingSystemVersion,
        pe.FILE_HEADER.Characteristics,
        optional.DllCharacteristics,
        pe.FILE_HEADER.Machine,
        int(optional.SizeOfCode != 0),
        0,
        optional.LoaderFlags,
        os.path.getsize(path),
        optional.CheckSum
    )


def query_information_process(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryInformationProcess(HANDLE Process, PROCESSINFOCLASS Class, PVOID Information, ULONG Length, PULONG ReturnLength)"""

    if not is_current_process(ql, args[0]):
        return STATUS_INVALID_HANDLE

    info_class, buffer, length, return_length = args[1] & 0xffffffff, args[2], args[3] & 0xffffffff, args[4]

    if info_class == PROCESS_BASIC_INFORMATION:
        kernel = ql.os.profile['KERNEL']

        # the PEB is the one the TEB of the loader points to, and the process is running: it has no exit status yet
        data = bytes(structs.make_process_basic_info(ql.arch.bits)(
            ExitStatus=STATUS_PENDING,
            PebBaseAddress=ql.loader.TEB.PebAddress,
            AffinityMask=(1 << current(ql)[1].threads) - 1,
            BasePriority=8,
            UniqueProcessId=kernel.getint('pid'),
            InheritedFromUniqueProcessId=kernel.getint('parent_pid')
        ))

    elif info_class == PROCESS_VM_COUNTERS:
        # VM_COUNTERS_EX: the peak and the size of the address space, page faults, peak and size of the working set, the pools, the page file and what is private;
        # the sizes are those of a small program, and the plain VM_COUNTERS is the same up to the private bytes
        data = struct.pack('<QQI4xQQQQQQQQQ', 1 << 30, 1 << 29, 4096, 12 << 20, 8 << 20, 200 << 10, 190 << 10, 30 << 10, 28 << 10, 2 << 20, 2 << 20, 3 << 20)

        if length == len(data) - 8:
            data = data[:-8]

    elif info_class == PROCESS_IMAGE_INFORMATION:
        # a shellcode has no image
        if ql.code:
            return STATUS_NOT_IMPLEMENTED

        data = image_information(ql.loader.path, ql.loader.pe_image_address)

    elif info_class == PROCESS_DEBUG_PORT:
        # no debugger is attached
        data = struct.pack('<Q', 0)

    elif info_class == PROCESS_EXECUTE_FLAGS:
        data = struct.pack('<I', getattr(ql.os, 'execute_flags', 0))

    else:
        return STATUS_INVALID_INFO_CLASS

    if return_length:
        ql.mem.write_ptr(return_length, len(data), 4)

    if length < len(data):
        return STATUS_INFO_LENGTH_MISMATCH

    ql.mem.write(buffer, data)

    return STATUS_SUCCESS


def set_information_process(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtSetInformationProcess(HANDLE Process, PROCESSINFOCLASS Class, PVOID Information, ULONG Length)"""

    if not is_current_process(ql, args[0]):
        return STATUS_INVALID_HANDLE

    info_class, buffer, length = args[1] & 0xffffffff, args[2], args[3] & 0xffffffff

    if info_class != PROCESS_EXECUTE_FLAGS:
        return STATUS_INVALID_INFO_CLASS

    if length != 4:
        return STATUS_INFO_LENGTH_MISMATCH

    ql.os.execute_flags = ql.mem.read_ptr(buffer, 4)

    return STATUS_SUCCESS


def query_system_time(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQuerySystemTime(PLARGE_INTEGER SystemTime)"""

    ql.mem.write_ptr(args[0], FILETIME_UNIX_EPOCH + time.time_ns() // 100, 8)

    return STATUS_SUCCESS


def query_performance_counter(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryPerformanceCounter(PLARGE_INTEGER Counter, PLARGE_INTEGER Frequency): a counter of 100ns ticks"""

    ql.mem.write_ptr(args[0], ql.os.thread_manager.now() // 100, 8)

    if args[1]:
        ql.mem.write_ptr(args[1], 10_000_000, 8)

    return STATUS_SUCCESS


def register(backend: PythonBackend) -> None:
    backend.register('NtQueryVolumeInformationFile')(query_volume_information_file)
    backend.register('NtQuerySystemInformation')(query_system_information)
    backend.register('NtQueryInformationToken')(query_information_token)
    backend.register('NtQueryInformationProcess')(query_information_process)
    backend.register('NtSetInformationProcess')(set_information_process)
    backend.register('NtQuerySystemTime')(query_system_time)
    backend.register('NtQueryPerformanceCounter')(query_performance_counter)
    backend.register('NtOpenProcessToken')(open_process_token)
    backend.register('NtOpenProcessTokenEx')(open_process_token_ex)
