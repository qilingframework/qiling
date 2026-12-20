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

from typing import Optional

import pefile

from qiling import Qiling
from qiling.os.windows.const import (
    STATUS_BUFFER_TOO_SMALL,
    STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_INFO_CLASS,
    STATUS_NOT_IMPLEMENTED,
    STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_SUCCESS
)
from qiling.os.windows.ntfile import NtFile, set_io_status
from qiling.os.windows.nthandles import is_current_process, lookup_handle
from qiling.os.windows.ntsyscall import NtSyscallArgs, PythonBackend

# FS_INFORMATION_CLASS: the ones that exist are 1 to 11
FILE_FS_DEVICE_INFORMATION = 4
FILE_FS_INFORMATION_CLASSES = range(1, 12)

FILE_DEVICE_DISK       = 7
FILE_DEVICE_IS_MOUNTED = 0x20

# SYSTEM_INFORMATION_CLASS: a class that only Wine knows
SYSTEM_WINE_VERSION_INFORMATION = 1000

# TOKEN_INFORMATION_CLASS
TOKEN_USER            = 1
TOKEN_ELEVATION_TYPE  = 18
TOKEN_ELEVATION       = 20

TOKEN_ELEVATION_TYPE_FULL = 2

# the pseudo handles of the token of the process, of the thread and of the thread falling back to the process
PSEUDO_TOKEN_HANDLES = (0xfffffffffffffffc, 0xfffffffffffffffb, 0xfffffffffffffffa)

# PROCESSINFOCLASS
PROCESS_DEBUG_PORT        = 7
PROCESS_EXECUTE_FLAGS     = 34
PROCESS_IMAGE_INFORMATION = 37

SECTION_IMAGE_INFORMATION_SIZE = 0x40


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

    info_class = args[0] & 0xffffffff

    # this is what a Windows system answers to a class it has never heard of
    if info_class == SYSTEM_WINE_VERSION_INFORMATION:
        return STATUS_INVALID_INFO_CLASS

    return STATUS_NOT_IMPLEMENTED


def _sid(text: str) -> bytes:
    """The binary form of a SID written as S-<revision>-<authority>-<subauthority>..."""

    revision, authority, *subauthorities = (int(part) for part in text.split('-')[1:])

    return struct.pack('>BB', revision, len(subauthorities)) + authority.to_bytes(6, 'big') + b''.join(struct.pack('<I', value) for value in subauthorities)


def query_information_token(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryInformationToken(HANDLE Token, TOKEN_INFORMATION_CLASS Class, PVOID Information, ULONG Length, PULONG ReturnLength)"""

    if args[0] not in PSEUDO_TOKEN_HANDLES:
        return STATUS_INVALID_HANDLE

    info_class, buffer, length, return_length = args[1] & 0xffffffff, args[2], args[3] & 0xffffffff, args[4]

    if info_class == TOKEN_USER:
        # TOKEN_USER: a pointer to the SID, its attributes, and the SID right after
        data = struct.pack('<QI4x', buffer + 16, 0) + _sid(ql.os.profile.get('USER', 'sid'))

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

    if info_class == PROCESS_IMAGE_INFORMATION:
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


def register(backend: PythonBackend) -> None:
    backend.register('NtQueryVolumeInformationFile')(query_volume_information_file)
    backend.register('NtQuerySystemInformation')(query_system_information)
    backend.register('NtQueryInformationToken')(query_information_token)
    backend.register('NtQueryInformationProcess')(query_information_process)
    backend.register('NtSetInformationProcess')(set_information_process)
