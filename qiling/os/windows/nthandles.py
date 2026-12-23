#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""NT syscalls that work on handles: NtClose, NtDuplicateObject and NtQueryObject.

They operate on the handle manager of the emulated process (`ql.os.handle_manager`). Only the
current process is supported: there is a single process, so a duplicate between two processes
cannot be expressed.
"""

import struct

from qiling import Qiling
from qiling.os.windows.const import (
    STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_INFO_CLASS,
    STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_SUCCESS
)
from qiling.os.windows.handle import Handle
from qiling.os.windows.ntsyscall import NtSyscallArgs, PythonBackend

class NtCloseable:
    """Base class of the objects that handles refer to and that have host resources to release."""

    def close(self) -> None:
        raise NotImplementedError


# options of NtDuplicateObject
DUPLICATE_CLOSE_SOURCE = 0x1
DUPLICATE_SAME_ACCESS  = 0x2

# OBJECT_INFORMATION_CLASS values, as of winternl.h. note that these are not what the ObjectBasicInformation
# constant in const.py says, which the existing NtQueryObject emulation relies on
OBJECT_BASIC_INFORMATION = 0
OBJECT_NAME_INFORMATION  = 1

OBJECT_BASIC_INFORMATION_SIZE = 0x38
UNICODE_STRING_SIZE = 16

# pseudo handles: -1 is the current process, -2 the current thread, down to -6
PSEUDO_HANDLE_MIN = 0xfffffffffffffffa


def _is_pseudo(handle: int) -> bool:
    return PSEUDO_HANDLE_MIN <= handle <= 0xffffffffffffffff


def is_current_process(ql: Qiling, handle: int) -> bool:
    return handle == 0xffffffffffffffff or handle == ql.os.pid


def normalize_handle(value: int) -> int:
    """A handle is 32 bits wide for the system, and a program that kept it in an int hands it back with the sign extended"""

    if value >> 32 == 0xffffffff and (value & 0xffffffff) < 0xfffff000:
        return value & 0xffffffff

    return value


def lookup_handle(ql: Qiling, value: int) -> 'Handle | None':
    """Find a kernel handle; the predefined handles are not."""

    manager = ql.os.handle_manager

    if value in manager.predefined:
        return None

    return manager.get(normalize_handle(value))


def nt_close(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtClose(HANDLE Handle)"""

    value = normalize_handle(args[0])

    # closing a pseudo handle is accepted and does nothing
    if _is_pseudo(value):
        return STATUS_SUCCESS

    if lookup_handle(ql, value) is None:
        return STATUS_INVALID_HANDLE

    manager = ql.os.handle_manager
    obj = manager.get(value).obj

    manager.delete(value)

    # duplicated handles share their object, which lives on until the last of them is closed
    if isinstance(obj, NtCloseable) and not any(handle.obj is obj for handle in manager.handles.values()):
        obj.close()

    return STATUS_SUCCESS


def nt_duplicate_object(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtDuplicateObject(HANDLE SourceProcessHandle, HANDLE SourceHandle, HANDLE TargetProcessHandle,
    PHANDLE TargetHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes, ULONG Options)"""

    source_process, source, target_process, target = args[0], args[1], args[2], args[3]
    access, options = args[4] & 0xffffffff, args[6] & 0xffffffff

    if not (is_current_process(ql, source_process) and is_current_process(ql, target_process)):
        return STATUS_INVALID_HANDLE

    handle = lookup_handle(ql, source)

    if handle is None:
        return STATUS_INVALID_HANDLE

    # the target is optional: without it, the call may only close the source
    if target:
        permissions = handle.permissions if options & DUPLICATE_SAME_ACCESS else access
        duplicate = Handle(obj=handle.obj, name=handle.name, permissions=permissions)

        ql.os.handle_manager.append(duplicate)
        ql.mem.write_ptr(target, duplicate.id, 8)

    if options & DUPLICATE_CLOSE_SOURCE:
        ql.os.handle_manager.delete(source)

    return STATUS_SUCCESS


def nt_query_object(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryObject(HANDLE Handle, OBJECT_INFORMATION_CLASS Class, PVOID Information, ULONG Length, PULONG ReturnLength)"""

    value, info_class, buffer, length, return_length = args[0], args[1] & 0xffffffff, args[2], args[3] & 0xffffffff, args[4]

    handle = lookup_handle(ql, value)

    if handle is None:
        return STATUS_INVALID_HANDLE

    if info_class == OBJECT_BASIC_INFORMATION:
        # attributes, access, handle count, pointer count, 2 pool charges, 3 reserved, 3 sizes, creation time
        data = struct.pack('<12IQ', 0, handle.permissions or 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0)

    elif info_class == OBJECT_NAME_INFORMATION:
        name = (handle.name or '').encode('utf-16le')

        # a UNICODE_STRING that points to its own text, which follows it
        data = struct.pack('<HHIQ', len(name), len(name) + 2, 0, buffer + UNICODE_STRING_SIZE) + name + b'\x00\x00'

    else:
        return STATUS_INVALID_INFO_CLASS

    if return_length:
        ql.mem.write_ptr(return_length, len(data), 4)

    if length < len(data):
        return STATUS_INFO_LENGTH_MISMATCH

    ql.mem.write(buffer, data)

    return STATUS_SUCCESS


# the directories of the object namespace that exist (all that is in them are the objects of the emulator, and the named ones are not supported)
OBJECT_DIRECTORIES = ('\\', '\\basenamedobjects', '\\sessions\\1\\basenamedobjects', '\\rpc control', '\\knowndlls', '\\device', '\\driver')


class NtDirectoryObject(NtCloseable):
    """What a handle to a directory of the object namespace refers to"""

    def __init__(self, name: str) -> None:
        self.name = name

    def close(self) -> None:
        pass


def read_unicode_string(ql: Qiling, pointer: int) -> str:
    """The text of the UNICODE_STRING at `pointer`"""

    length, buffer = ql.mem.read_ptr(pointer, 2), ql.mem.read_ptr(pointer + 8, 8)

    return bytes(ql.mem.read(buffer, length)).decode('utf-16le')


def nt_open_directory_object(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtOpenDirectoryObject(PHANDLE Directory, ACCESS_MASK Access, POBJECT_ATTRIBUTES Attributes)"""

    name = read_unicode_string(ql, ql.mem.read_ptr(args[2] + 0x10, 8)) if args[2] and ql.mem.read_ptr(args[2] + 0x10, 8) else ''

    if name.casefold().rstrip('\\') not in OBJECT_DIRECTORIES and name != '\\':
        return STATUS_OBJECT_NAME_NOT_FOUND

    handle = Handle(obj=NtDirectoryObject(name), name=name, permissions=args[1] & 0xffffffff)
    ql.os.handle_manager.append(handle)

    ql.mem.write_ptr(args[0], handle.id, 8)

    return STATUS_SUCCESS


def register(backend: PythonBackend) -> None:
    backend.register('NtOpenDirectoryObject')(nt_open_directory_object)
    backend.register('NtClose')(nt_close)
    backend.register('NtDuplicateObject')(nt_duplicate_object)
    backend.register('NtQueryObject')(nt_query_object)
