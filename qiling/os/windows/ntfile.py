#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""NT file syscalls: NtCreateFile, NtOpenFile, NtReadFile, NtWriteFile and NtQueryInformationFile.

Files live in the rootfs: NT paths (`\\??\\C:\\...`) are translated by the path helper of the emulated
process, which keeps them inside it and matches names case-insensitively. All operations are
synchronous; events, APCs and I/O completion are not supported.
"""

import fnmatch
import ntpath
import os
import struct

from stat import S_ISDIR as _S_ISDIR
from typing import Optional

from qiling import Qiling
from qiling.os.windows.const import (
    STATUS_ACCESS_DENIED,
    STATUS_BUFFER_OVERFLOW,
    STATUS_BUFFER_TOO_SMALL,
    STATUS_END_OF_FILE,
    STATUS_FILE_IS_A_DIRECTORY,
    STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_DEVICE_REQUEST,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER,
    STATUS_NO_MORE_FILES,
    STATUS_NO_SUCH_FILE,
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
FILE_DISPOSITION_INFORMATION = 13
FILE_ALLOCATION_INFORMATION = 19
FILE_END_OF_FILE_INFORMATION = 20

# the classes of NtQueryDirectoryFile that are answered
FILE_DIRECTORY_INFORMATION          = 1
FILE_FULL_DIRECTORY_INFORMATION     = 2
FILE_BOTH_DIRECTORY_INFORMATION     = 3
FILE_NAMES_INFORMATION              = 12
FILE_ID_BOTH_DIRECTORY_INFORMATION  = 37
FILE_ID_FULL_DIRECTORY_INFORMATION  = 38

# flags of NtQueryDirectoryFileEx
SL_RESTART_SCAN        = 0x1
SL_RETURN_SINGLE_ENTRY = 0x2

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

        # the enumeration of a directory handle: what is left to return, and the pattern of the first call
        self.listing: Optional[list] = None
        self.delete_on_close = False
        self.pattern = '*'

    @property
    def closed(self) -> bool:
        return self.file is not None and self.file.closed

    def close(self) -> None:
        if self.file is not None:
            self.file.close()

        if self.delete_on_close:
            try:
                (os.rmdir if self.directory else os.remove)(self.host_path)
            except OSError:
                pass


# the objects that a name of the device namespace (\\Device\\Afd) opens, by the name in lower case: a function of the emulator that makes the object
# the handle refers to
DEVICE_NAMESPACE: dict = {}

# the devices that a DOS name (\\\\.\\Nsi) opens, which have no file: the network store interface, that iphlpapi talks to
DEVICES = ('nsi',)


class NtDevice(NtCloseable):
    """What a handle to a device refers to"""

    def __init__(self, name: str) -> None:
        self.name = name

    def close(self) -> None:
        pass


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

    if name.casefold() in DEVICE_NAMESPACE:
        return STATUS_SUCCESS, name

    # other namespaces (devices, pipes...) are not supported
    return STATUS_OBJECT_PATH_NOT_FOUND, None


def _open(ql: Qiling, handle_ptr: int, access: int, attributes: int, iosb: int, disposition: int, options: int) -> int:
    status, dos_path = _resolve(ql, attributes)

    if status != STATUS_SUCCESS:
        return set_io_status(ql, iosb, status)

    if dos_path.casefold() in DEVICE_NAMESPACE:
        handle = Handle(obj=DEVICE_NAMESPACE[dos_path.casefold()](ql), name=dos_path, permissions=access)
        ql.os.handle_manager.append(handle)

        ql.mem.write_ptr(handle_ptr, handle.id, 8)

        return set_io_status(ql, iosb, STATUS_SUCCESS, FILE_OPENED)

    if dos_path.casefold() in DEVICES:
        handle = Handle(obj=NtDevice(dos_path.casefold()), name=dos_path, permissions=access)
        ql.os.handle_manager.append(handle)

        ql.mem.write_ptr(handle_ptr, handle.id, 8)

        return set_io_status(ql, iosb, STATUS_SUCCESS, FILE_OPENED)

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

    # the console is a device, with no file to tell about
    if isinstance(file, NtStandardStream):
        return set_io_status(ql, iosb, STATUS_INVALID_DEVICE_REQUEST)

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


def nt_set_information_file(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtSetInformationFile(HANDLE File, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS Class)

    Times (basic information), the position, the end of the file and its allocation, and delete on close; not renames."""

    iosb, buffer, length, info_class = args[1], args[2], args[3] & 0xffffffff, args[4] & 0xffffffff

    handle = _file_of(ql, args[0])

    if handle is None:
        return set_io_status(ql, iosb, STATUS_INVALID_HANDLE)

    file = handle.obj

    if not isinstance(file, NtFile):
        return set_io_status(ql, iosb, STATUS_OBJECT_TYPE_MISMATCH)

    if isinstance(file, NtStandardStream):
        return set_io_status(ql, iosb, STATUS_INVALID_DEVICE_REQUEST)

    sizes = {FILE_BASIC_INFORMATION: 40, FILE_POSITION_INFORMATION: 8, FILE_END_OF_FILE_INFORMATION: 8, FILE_ALLOCATION_INFORMATION: 8, FILE_DISPOSITION_INFORMATION: 1}

    if info_class not in sizes:
        ql.log.warning(f'setting file information class {info_class} is not implemented')

        return set_io_status(ql, iosb, STATUS_NOT_IMPLEMENTED)

    if length < sizes[info_class]:
        return set_io_status(ql, iosb, STATUS_INFO_LENGTH_MISMATCH)

    data = bytes(ql.mem.read(buffer, sizes[info_class]))

    if info_class == FILE_BASIC_INFORMATION:
        _, accessed, written, _, _ = struct.unpack('<QQQQI', data[:36])

        # zero leaves a time as it is
        if accessed or written:
            stat = os.stat(file.host_path)

            def seconds(filetime: int, current: float) -> float:
                return (filetime / 10_000_000 - FILETIME_UNIX_EPOCH_SECONDS) if filetime else current

            os.utime(file.host_path, (seconds(accessed, stat.st_atime), seconds(written, stat.st_mtime)))

    elif info_class == FILE_POSITION_INFORMATION:
        if file.directory:
            return set_io_status(ql, iosb, STATUS_INVALID_DEVICE_REQUEST)

        file.file.seek(struct.unpack('<Q', data)[0])

    elif info_class == FILE_END_OF_FILE_INFORMATION:
        if file.directory or not file.writable:
            return set_io_status(ql, iosb, STATUS_ACCESS_DENIED)

        file.file.truncate(struct.unpack('<Q', data)[0])

    elif info_class == FILE_DISPOSITION_INFORMATION:
        file.delete_on_close = bool(data[0])

    # the allocation of a file is not kept apart from its size

    return set_io_status(ql, iosb, STATUS_SUCCESS)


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

    if isinstance(file, NtStandardStream):
        return set_io_status(ql, iosb, STATUS_INVALID_DEVICE_REQUEST)

    # the object id of a file is made of what identifies it on the host: its inode and its device
    stat = os.stat(file.host_path)

    ql.mem.write(output, struct.pack('<QQ', stat.st_ino, stat.st_dev).ljust(OBJECT_ID_BUFFER_SIZE, b'\x00'))

    return set_io_status(ql, iosb, STATUS_SUCCESS, OBJECT_ID_BUFFER_SIZE)


def _attributes_of(ql: Qiling, attributes: int) -> tuple[int, Optional[os.stat_result]]:
    """Find the file that OBJECT_ATTRIBUTES name, without opening it: returns (status, stat)"""

    status, dos_path = _resolve(ql, attributes)

    if dos_path is None:
        return status, None

    found = _find_host_path(ql, dos_path)

    if found is None:
        return STATUS_OBJECT_PATH_NOT_FOUND, None

    host, exists, parent_exists = found

    if not exists:
        return (STATUS_OBJECT_NAME_NOT_FOUND if parent_exists else STATUS_OBJECT_PATH_NOT_FOUND), None

    return STATUS_SUCCESS, os.stat(host)


def nt_query_attributes_file(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryAttributesFile(POBJECT_ATTRIBUTES ObjectAttributes, PFILE_BASIC_INFORMATION FileInformation)"""

    status, stat = _attributes_of(ql, args[0])

    if stat is None:
        return status

    attributes = FILE_ATTRIBUTE_DIRECTORY if _S_ISDIR(stat.st_mode) else FILE_ATTRIBUTE_NORMAL

    ql.mem.write(args[1], struct.pack('<QQQQI4x', _filetime(stat.st_ctime), _filetime(stat.st_atime), _filetime(stat.st_mtime), _filetime(stat.st_ctime), attributes))

    return STATUS_SUCCESS


def nt_query_full_attributes_file(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryFullAttributesFile(POBJECT_ATTRIBUTES ObjectAttributes, PFILE_NETWORK_OPEN_INFORMATION FileInformation)"""

    status, stat = _attributes_of(ql, args[0])

    if stat is None:
        return status

    directory = _S_ISDIR(stat.st_mode)
    size = 0 if directory else stat.st_size

    ql.mem.write(args[1], struct.pack('<QQQQQQI4x', _filetime(stat.st_ctime), _filetime(stat.st_atime), _filetime(stat.st_mtime), _filetime(stat.st_ctime),
                                      (size + 0xfff) & ~0xfff, size, FILE_ATTRIBUTE_DIRECTORY if directory else FILE_ATTRIBUTE_NORMAL))

    return STATUS_SUCCESS


def _dos_match(pattern: str, name: str) -> bool:
    """Whether a name matches a pattern with the wildcards of the file system: * and ?, and the DOS ones < > and "."""

    pattern = pattern.casefold().replace('<', '*').replace('>', '?').replace('"', '.')

    # *.* is every name, with an extension or not
    if pattern == '*.*':
        pattern = '*'

    return fnmatch.fnmatchcase(name.casefold(), pattern.replace('[', '[[]'))


def _directory_entry(info_class: int, name: str, path: str, index: int) -> bytes:
    """One FILE_*_DIRECTORY_INFORMATION record of the class, without the offset of the next one"""

    stat = os.stat(path)
    is_directory = os.path.isdir(path)

    encoded = name.encode('utf-16le')
    size = 0 if is_directory else stat.st_size
    attributes = FILE_ATTRIBUTE_DIRECTORY if is_directory else FILE_ATTRIBUTE_NORMAL
    times = struct.pack('<QQQQ', _filetime(stat.st_ctime), _filetime(stat.st_atime), _filetime(stat.st_mtime), _filetime(stat.st_ctime))

    if info_class == FILE_NAMES_INFORMATION:
        return struct.pack('<II', 0, index) + struct.pack('<I', len(encoded)) + encoded

    head = struct.pack('<II', 0, index) + times + struct.pack('<QQII', size, (size + 0xfff) & ~0xfff, attributes, len(encoded))

    if info_class == FILE_DIRECTORY_INFORMATION:
        return head + encoded

    # the extended attributes, which there are none of
    if info_class == FILE_FULL_DIRECTORY_INFORMATION:
        return head + struct.pack('<I', 0) + encoded

    # a short name of no length, in its place of 12 characters
    if info_class == FILE_BOTH_DIRECTORY_INFORMATION:
        return head + struct.pack('<IB1x24s', 0, 0, b'') + encoded

    if info_class == FILE_ID_FULL_DIRECTORY_INFORMATION:
        return head + struct.pack('<I4xQ', 0, stat.st_ino) + encoded

    # FILE_ID_BOTH_DIRECTORY_INFORMATION
    return head + struct.pack('<IB1x24s2xQ', 0, 0, b'', stat.st_ino) + encoded


DIRECTORY_CLASSES = (FILE_DIRECTORY_INFORMATION, FILE_FULL_DIRECTORY_INFORMATION, FILE_BOTH_DIRECTORY_INFORMATION, FILE_NAMES_INFORMATION,
                     FILE_ID_BOTH_DIRECTORY_INFORMATION, FILE_ID_FULL_DIRECTORY_INFORMATION)


def _query_directory(ql: Qiling, handle_value: int, iosb: int, buffer: int, length: int, info_class: int, single: bool, pattern_ptr: int, restart: bool) -> int:
    handle = _file_of(ql, handle_value)

    if handle is None:
        return set_io_status(ql, iosb, STATUS_INVALID_HANDLE)

    directory = handle.obj

    if not isinstance(directory, NtFile):
        return set_io_status(ql, iosb, STATUS_OBJECT_TYPE_MISMATCH)

    if not directory.directory:
        return set_io_status(ql, iosb, STATUS_INVALID_PARAMETER)

    if info_class not in DIRECTORY_CLASSES:
        return set_io_status(ql, iosb, STATUS_INVALID_INFO_CLASS)

    # the first call, or a restart, reads the directory; the pattern is that of the first call
    first = directory.listing is None or restart

    if first:
        if pattern_ptr:
            directory.pattern = _read_unicode_string(ql, pattern_ptr)
        elif directory.listing is None:
            directory.pattern = '*'

        names = ['.', '..'] + sorted(os.listdir(directory.host_path), key=str.casefold)
        directory.listing = [name for name in names if _dos_match(directory.pattern, name)]

    if not directory.listing:
        return set_io_status(ql, iosb, STATUS_NO_SUCH_FILE if first else STATUS_NO_MORE_FILES)

    records = []
    used = 0

    for name in directory.listing:
        entry = _directory_entry(info_class, name, os.path.join(directory.host_path, name), len(records))

        # the records are aligned on 8 bytes, the last one is not padded
        if used + len(entry) > length:
            break

        records.append(entry)
        used += len(entry) + -len(entry) % 8

        if single:
            break

    if not records:
        return set_io_status(ql, iosb, STATUS_BUFFER_OVERFLOW)

    del directory.listing[:len(records)]

    # every record but the last tells where the next one is
    data = b''.join(struct.pack('<I', len(entry) + -len(entry) % 8) + entry[4:] + b'\x00' * (-len(entry) % 8) for entry in records[:-1]) + records[-1]

    ql.mem.write(buffer, data)

    return set_io_status(ql, iosb, STATUS_SUCCESS, len(data))


def nt_query_directory_file(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryDirectoryFile(HANDLE File, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS Class, BOOLEAN ReturnSingleEntry, PUNICODE_STRING FileName, BOOLEAN RestartScan)"""

    return _query_directory(ql, args[0], args[4], args[5], args[6] & 0xffffffff, args[7] & 0xffffffff, bool(args[8] & 0xff), args[9], bool(args[10] & 0xff))


def nt_query_directory_file_ex(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryDirectoryFileEx(HANDLE File, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS Class, ULONG QueryFlags, PUNICODE_STRING FileName)"""

    flags = args[8] & 0xffffffff

    return _query_directory(ql, args[0], args[4], args[5], args[6] & 0xffffffff, args[7] & 0xffffffff, bool(flags & SL_RETURN_SINGLE_ENTRY), args[9], bool(flags & SL_RESTART_SCAN))


def register(backend: PythonBackend) -> None:
    backend.register('NtSetInformationFile')(nt_set_information_file)
    backend.register('NtQueryAttributesFile')(nt_query_attributes_file)
    backend.register('NtQueryFullAttributesFile')(nt_query_full_attributes_file)
    backend.register('NtQueryDirectoryFile')(nt_query_directory_file)
    backend.register('NtQueryDirectoryFileEx')(nt_query_directory_file_ex)
    backend.register('NtCreateFile')(nt_create_file)
    backend.register('NtOpenFile')(nt_open_file)
    backend.register('NtReadFile')(nt_read_file)
    backend.register('NtWriteFile')(nt_write_file)
    backend.register('NtQueryInformationFile')(nt_query_information_file)
    backend.register('NtFsControlFile')(nt_fs_control_file)
