#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""NT file syscalls: NtCreateFile, NtOpenFile, NtReadFile, NtWriteFile and NtQueryInformationFile.

Files live in the rootfs: NT paths (`\\??\\C:\\...`) are translated by the path helper of the emulated
process, which keeps them inside it and matches names case-insensitively. All operations are
synchronous; events, APCs and I/O completion are not supported.
"""

import ntpath
import os
import struct

from typing import Optional

from qiling import Qiling
from qiling.os.windows.const import (
    STATUS_ACCESS_DENIED,
    STATUS_BUFFER_TOO_SMALL,
    STATUS_END_OF_FILE,
    STATUS_FILE_IS_A_DIRECTORY,
    STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_DEVICE_REQUEST,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER,
    STATUS_NOT_A_DIRECTORY,
    STATUS_NOT_IMPLEMENTED,
    STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_SUCCESS
)
from qiling.os.windows.handle import Handle
from qiling.os.windows.nthandles import NtCloseable
from qiling.os.windows.ntsyscall import NtSyscallArgs, PythonBackend

# access rights
FILE_READ_DATA    = 0x00000001
FILE_WRITE_DATA   = 0x00000002
FILE_APPEND_DATA  = 0x00000004
FILE_EXECUTE      = 0x00000020
GENERIC_ALL       = 0x10000000
GENERIC_EXECUTE   = 0x20000000
GENERIC_WRITE     = 0x40000000
GENERIC_READ      = 0x80000000

READ_ACCESS  = FILE_READ_DATA | FILE_EXECUTE | GENERIC_READ | GENERIC_EXECUTE | GENERIC_ALL
WRITE_ACCESS = FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL

# create dispositions
FILE_SUPERSEDE    = 0
FILE_OPEN         = 1
FILE_CREATE       = 2
FILE_OPEN_IF      = 3
FILE_OVERWRITE    = 4
FILE_OVERWRITE_IF = 5

# create options
FILE_DIRECTORY_FILE     = 0x00000001
FILE_NON_DIRECTORY_FILE = 0x00000040

# what happened, reported in IO_STATUS_BLOCK.Information
FILE_SUPERSEDED  = 0
FILE_OPENED      = 1
FILE_CREATED     = 2
FILE_OVERWRITTEN = 3

# special byte offsets
FILE_WRITE_TO_END_OF_FILE       = -1
FILE_USE_FILE_POINTER_POSITION  = -2

# FILE_INFORMATION_CLASS values
FILE_BASIC_INFORMATION    = 4
FILE_STANDARD_INFORMATION = 5
FILE_POSITION_INFORMATION = 14

# file system control codes
FSCTL_GET_OBJECT_ID = 0x0009009c

# the size of FILE_OBJECTID_BUFFER
OBJECT_ID_BUFFER_SIZE = 64

FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_NORMAL    = 0x80

# seconds between 1601-01-01 (the Windows epoch) and 1970-01-01
FILETIME_UNIX_EPOCH_SECONDS = 11644473600

# the prefixes that name a dos path in the NT object namespace
DOS_PREFIXES = ('\\??\\', '\\DosDevices\\', '\\\\?\\')


class NtFile(NtCloseable):
    """What a file handle refers to."""

    def __init__(self, host_path: str, dos_path: str, readable: bool, writable: bool, directory: bool, file=None) -> None:
        self.host_path = host_path
        self.dos_path = dos_path
        self.readable = readable
        self.writable = writable
        self.directory = directory
        self.file = file

    @property
    def closed(self) -> bool:
        return self.file is not None and self.file.closed

    def close(self) -> None:
        if self.file is not None:
            self.file.close()


class NtStandardStream(NtFile):
    """What a handle of a standard stream of the emulated process refers to. The stream belongs to the emulator, which may
    replace it (`ql.os.stdout = ...`) after the process started, so it is looked up on every use; closing the handle leaves
    it open."""

    def __init__(self, ql: Qiling, name: str, readable: bool) -> None:
        self.ql = ql
        self.name = name

        super().__init__('', f'\\Device\\ConDrv\\{name}', readable, not readable, False)

    @property
    def file(self):
        return getattr(self.ql.os, self.name)

    @file.setter
    def file(self, value) -> None:
        pass

    def close(self) -> None:
        pass


def _filetime(seconds: float) -> int:
    return int((seconds + FILETIME_UNIX_EPOCH_SECONDS) * 10_000_000)


def set_io_status(ql: Qiling, iosb: int, status: int, information: int = 0) -> int:
    # IO_STATUS_BLOCK: the status, padded to a pointer, and the information
    if iosb:
        ql.mem.write(iosb, struct.pack('<QQ', status, information))

    return status


def _read_unicode_string(ql: Qiling, pointer: int) -> str:
    length = ql.mem.read_ptr(pointer, 2)
    buffer = ql.mem.read_ptr(pointer + 8, 8)

    return bytes(ql.mem.read(buffer, length)).decode('utf-16le')


def _file_of(ql: Qiling, value: int) -> Optional[Handle]:
    manager = ql.os.handle_manager

    return None if value in manager.predefined else manager.get(value)


def _find_host_path(ql: Qiling, dos_path: str) -> Optional[tuple[str, bool, bool]]:
    """Translate a dos path to a host path inside the rootfs.

    Returns (host path, whether it exists, whether its directory exists), or None if the path does not
    lead anywhere inside the rootfs.
    """

    path = ql.os.path
    host = path.virtual_to_host_path(dos_path)

    if not path.is_safe_host_path(host):
        return None

    if os.path.lexists(host):
        return path.host_casefold_path(host) or host, True, True

    # the name may exist in another case, in which case so may its directory
    parent, name = os.path.split(host)
    folded_parent = path.host_casefold_path(parent) if parent else None

    if folded_parent is None:
        return host, False, False

    folded = path.host_casefold_path(os.path.join(folded_parent, name))

    if folded is not None:
        return folded, True, True

    return os.path.join(folded_parent, name), False, True


def _resolve(ql: Qiling, attributes: int) -> tuple[int, Optional[str]]:
    """Decode OBJECT_ATTRIBUTES into (status, dos path)."""

    # OBJECT_ATTRIBUTES: Length, RootDirectory, ObjectName, ...
    root = ql.mem.read_ptr(attributes + 8, 8)
    name = _read_unicode_string(ql, ql.mem.read_ptr(attributes + 0x10, 8))

    if root:
        handle = _file_of(ql, root)

        if handle is None:
            return STATUS_INVALID_HANDLE, None

        if not isinstance(handle.obj, NtFile) or not handle.obj.directory:
            return STATUS_OBJECT_TYPE_MISMATCH, None

        return STATUS_SUCCESS, ntpath.join(handle.obj.dos_path, name)

    for prefix in DOS_PREFIXES:
        if name.startswith(prefix):
            return STATUS_SUCCESS, name[len(prefix):]

    # other namespaces (devices, pipes...) are not supported
    return STATUS_OBJECT_PATH_NOT_FOUND, None


def _open(ql: Qiling, handle_ptr: int, access: int, attributes: int, iosb: int, disposition: int, options: int) -> int:
    status, dos_path = _resolve(ql, attributes)

    if status != STATUS_SUCCESS:
        return set_io_status(ql, iosb, status)

    found = _find_host_path(ql, dos_path)

    if found is None:
        return set_io_status(ql, iosb, STATUS_OBJECT_PATH_NOT_FOUND)

    host, exists, parent_exists = found

    if not parent_exists:
        return set_io_status(ql, iosb, STATUS_OBJECT_PATH_NOT_FOUND)

    is_directory = exists and os.path.isdir(host)

    if exists and options & FILE_DIRECTORY_FILE and not is_directory:
        return set_io_status(ql, iosb, STATUS_NOT_A_DIRECTORY)

    if is_directory and options & FILE_NON_DIRECTORY_FILE:
        return set_io_status(ql, iosb, STATUS_FILE_IS_A_DIRECTORY)

    creates = disposition in (FILE_SUPERSEDE, FILE_CREATE, FILE_OPEN_IF, FILE_OVERWRITE_IF)
    truncates = disposition in (FILE_SUPERSEDE, FILE_OVERWRITE, FILE_OVERWRITE_IF)

    if disposition not in (FILE_SUPERSEDE, FILE_OPEN, FILE_CREATE, FILE_OPEN_IF, FILE_OVERWRITE, FILE_OVERWRITE_IF):
        return set_io_status(ql, iosb, STATUS_INVALID_PARAMETER)

    if exists and disposition == FILE_CREATE:
        return set_io_status(ql, iosb, STATUS_OBJECT_NAME_COLLISION)

    if not exists and not creates:
        return set_io_status(ql, iosb, STATUS_OBJECT_NAME_NOT_FOUND)

    readable = bool(access & READ_ACCESS)
    writable = bool(access & WRITE_ACCESS)

    if exists:
        information = {FILE_SUPERSEDE: FILE_SUPERSEDED, FILE_OVERWRITE: FILE_OVERWRITTEN, FILE_OVERWRITE_IF: FILE_OVERWRITTEN}.get(disposition, FILE_OPENED)

        if truncates and not is_directory and not writable:
            return set_io_status(ql, iosb, STATUS_ACCESS_DENIED)
    else:
        information = FILE_CREATED

    file = None

    if options & FILE_DIRECTORY_FILE or is_directory:
        if not exists:
            os.mkdir(host)

        is_directory = True

    else:
        if not exists:
            open(host, 'xb').close()

        elif truncates:
            open(host, 'wb').close()

        file = open(host, 'r+b' if writable else 'rb')

    handle = Handle(obj=NtFile(host, dos_path, readable, writable, is_directory, file), name='\\??\\' + dos_path, permissions=access)
    ql.os.handle_manager.append(handle)

    ql.mem.write_ptr(handle_ptr, handle.id, 8)

    return set_io_status(ql, iosb, STATUS_SUCCESS, information)


def nt_create_file(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock,
    PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions,
    PVOID EaBuffer, ULONG EaLength)"""

    return _open(ql, args[0], args[1] & 0xffffffff, args[2], args[3], args[7] & 0xffffffff, args[8] & 0xffffffff)


def nt_open_file(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtOpenFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock,
    ULONG ShareAccess, ULONG OpenOptions)"""

    return _open(ql, args[0], args[1] & 0xffffffff, args[2], args[3], FILE_OPEN, args[5] & 0xffffffff)


def _transfer(ql: Qiling, args: NtSyscallArgs, writing: bool) -> int:
    # (FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ByteOffset, Key)
    iosb, buffer, length, offset_ptr = args[4], args[5], args[6] & 0xffffffff, args[7]

    handle = _file_of(ql, args[0])

    if handle is None:
        return set_io_status(ql, iosb, STATUS_INVALID_HANDLE)

    file = handle.obj

    if not isinstance(file, NtFile):
        return set_io_status(ql, iosb, STATUS_OBJECT_TYPE_MISMATCH)

    if file.directory:
        return set_io_status(ql, iosb, STATUS_INVALID_DEVICE_REQUEST)

    if not (file.writable if writing else file.readable):
        return set_io_status(ql, iosb, STATUS_ACCESS_DENIED)

    if offset_ptr:
        offset = ql.mem.read_ptr(offset_ptr, 8, signed=True)

        if offset >= 0:
            file.file.seek(offset)
        elif offset == FILE_WRITE_TO_END_OF_FILE and writing:
            file.file.seek(0, os.SEEK_END)
        elif offset != FILE_USE_FILE_POINTER_POSITION:
            return set_io_status(ql, iosb, STATUS_INVALID_PARAMETER)

    if writing:
        written = file.file.write(bytes(ql.mem.read(buffer, length)))
        # the streams of the emulator are not all files that can be flushed
        if hasattr(file.file, 'flush'):
            file.file.flush()

        return set_io_status(ql, iosb, STATUS_SUCCESS, written)

    data = file.file.read(length)

    if length and not data:
        return set_io_status(ql, iosb, STATUS_END_OF_FILE)

    ql.mem.write(buffer, data)

    return set_io_status(ql, iosb, STATUS_SUCCESS, len(data))


def nt_read_file(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtReadFile(HANDLE File, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key)"""

    return _transfer(ql, args, writing=False)


def nt_write_file(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtWriteFile: the same parameters as NtReadFile"""

    return _transfer(ql, args, writing=True)


def nt_query_information_file(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryInformationFile(HANDLE File, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS Class)"""

    iosb, buffer, length, info_class = args[1], args[2], args[3] & 0xffffffff, args[4] & 0xffffffff

    handle = _file_of(ql, args[0])

    if handle is None:
        return set_io_status(ql, iosb, STATUS_INVALID_HANDLE)

    file = handle.obj

    if not isinstance(file, NtFile):
        return set_io_status(ql, iosb, STATUS_OBJECT_TYPE_MISMATCH)

    stat = os.stat(file.host_path)

    if info_class == FILE_BASIC_INFORMATION:
        attributes = FILE_ATTRIBUTE_DIRECTORY if file.directory else FILE_ATTRIBUTE_NORMAL

        data = struct.pack('<QQQQI4x', _filetime(stat.st_ctime), _filetime(stat.st_atime), _filetime(stat.st_mtime), _filetime(stat.st_ctime), attributes)

    elif info_class == FILE_STANDARD_INFORMATION:
        size = 0 if file.directory else stat.st_size
        allocation = (size + 0xfff) & ~0xfff

        data = struct.pack('<QQIBB2x', allocation, size, stat.st_nlink, 0, int(file.directory))

    elif info_class == FILE_POSITION_INFORMATION:
        data = struct.pack('<Q', 0 if file.directory else file.file.tell())

    else:
        return set_io_status(ql, iosb, STATUS_INVALID_INFO_CLASS)

    if length < len(data):
        return set_io_status(ql, iosb, STATUS_INFO_LENGTH_MISMATCH)

    ql.mem.write(buffer, data)

    return set_io_status(ql, iosb, STATUS_SUCCESS, len(data))


def nt_fs_control_file(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtFsControlFile(HANDLE File, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    ULONG FsControlCode, PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength)

    Only FSCTL_GET_OBJECT_ID is answered; any other code is reported as not implemented.
    """

    iosb, code, output, output_length = args[4], args[5] & 0xffffffff, args[8], args[9] & 0xffffffff

    handle = _file_of(ql, args[0])

    if handle is None:
        return set_io_status(ql, iosb, STATUS_INVALID_HANDLE)

    file = handle.obj

    if not isinstance(file, NtFile):
        return set_io_status(ql, iosb, STATUS_OBJECT_TYPE_MISMATCH)

    if code != FSCTL_GET_OBJECT_ID:
        ql.log.warning(f'file system control {code:#x} is not implemented')

        return set_io_status(ql, iosb, STATUS_NOT_IMPLEMENTED)

    if output_length < OBJECT_ID_BUFFER_SIZE:
        return set_io_status(ql, iosb, STATUS_BUFFER_TOO_SMALL)

    # the object id of a file is made of what identifies it on the host: its inode and its device
    stat = os.stat(file.host_path)

    ql.mem.write(output, struct.pack('<QQ', stat.st_ino, stat.st_dev).ljust(OBJECT_ID_BUFFER_SIZE, b'\x00'))

    return set_io_status(ql, iosb, STATUS_SUCCESS, OBJECT_ID_BUFFER_SIZE)


def register(backend: PythonBackend) -> None:
    backend.register('NtCreateFile')(nt_create_file)
    backend.register('NtOpenFile')(nt_open_file)
    backend.register('NtReadFile')(nt_read_file)
    backend.register('NtWriteFile')(nt_write_file)
    backend.register('NtQueryInformationFile')(nt_query_information_file)
    backend.register('NtFsControlFile')(nt_fs_control_file)
