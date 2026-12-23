#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""NT registry syscalls: NtOpenKey, NtCreateKey, NtQueryValueKey, NtSetValueKey, NtEnumerateKey,
NtEnumerateValueKey and NtDeleteKey.

They work on the registry manager of the emulated process: the hive files of the rootfs are read only,
and everything that is created or set goes to its overlay, which is saved when the run ends. Keys of the
hives cannot be deleted. Key and value names are case-insensitive.

Only the `\\Registry\\Machine` and `\\Registry\\User\\<sid>` trees are supported, and every user is the
current user.
"""

import struct

from typing import Optional

from qiling import Qiling
from qiling.os.windows.const import (
    REG_TYPES,
    STATUS_ACCESS_DENIED,
    STATUS_BUFFER_OVERFLOW,
    STATUS_BUFFER_TOO_SMALL,
    STATUS_CANNOT_DELETE,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER,
    STATUS_KEY_DELETED,
    STATUS_NO_MORE_ENTRIES,
    STATUS_NOT_IMPLEMENTED,
    STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_PENDING,
    STATUS_SUCCESS
)
from qiling.os.windows.handle import Handle
from qiling.os.windows.nthandles import NtCloseable, lookup_handle
from qiling.os.windows.ntsyscall import NtSyscallArgs, PythonBackend

# KEY_VALUE_INFORMATION_CLASS
KEY_VALUE_BASIC_INFORMATION   = 0
KEY_VALUE_FULL_INFORMATION    = 1
KEY_VALUE_PARTIAL_INFORMATION = 2

# KEY_INFORMATION_CLASS, only the basic one is supported
KEY_BASIC_INFORMATION = 0
KEY_NODE_INFORMATION = 1
KEY_FULL_INFORMATION = 2
KEY_NAME_INFORMATION = 3
KEY_CACHED_INFORMATION = 4

# dispositions of NtCreateKey
REG_CREATED_NEW_KEY     = 1
REG_OPENED_EXISTING_KEY = 2

# value types
REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_LINK, REG_MULTI_SZ, REG_QWORD = 1, 2, 3, 4, 5, 6, 7, 11

_STRING_TYPES = (REG_SZ, REG_EXPAND_SZ, REG_LINK)


class NtKey(NtCloseable):
    """What a registry key handle refers to."""

    def __init__(self, path: str, nt_name: str) -> None:
        # the key as the registry manager knows it, e.g. HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft
        self.path = path
        self.nt_name = nt_name

    def close(self) -> None:
        pass


def _manager_path(name: str) -> Optional[str]:
    """Translate an NT name to the path used by the registry manager"""

    parts = [part for part in name.split('\\') if part]

    if len(parts) < 2 or parts[0].casefold() != 'registry':
        return None

    tree = parts[1].casefold()

    if tree == 'machine':
        return '\\'.join(['HKEY_LOCAL_MACHINE'] + parts[2:])

    # the name of the user is its sid, which is not told apart
    if tree == 'user' and len(parts) >= 3:
        return '\\'.join(['HKEY_CURRENT_USER'] + parts[3:])

    return None


def _encode(kind: int, value) -> bytes:
    """The bytes of a registry value, as the guest sees them"""

    if kind in _STRING_TYPES:
        return f'{value}\x00'.encode('utf-16le')

    if kind == REG_MULTI_SZ:
        strings = value if isinstance(value, list) else str(value).split('\x00')

        return ''.join(f'{string}\x00' for string in strings if string).encode('utf-16le') + b'\x00\x00'

    if kind == REG_DWORD:
        return struct.pack('<I', value)

    if kind == REG_DWORD_BIG_ENDIAN:
        return struct.pack('>I', value)

    if kind == REG_QWORD:
        return struct.pack('<Q', value)

    # binary data is kept as hex text in the overlay, as json cannot hold bytes
    return bytes.fromhex(value) if isinstance(value, str) else bytes(value or b'')


def _decode(kind: int, data: bytes):
    """What the overlay keeps of the bytes of a registry value"""

    if kind in _STRING_TYPES:
        return data.decode('utf-16le').rstrip('\x00')

    if kind == REG_MULTI_SZ:
        return [string for string in data.decode('utf-16le').split('\x00') if string]

    if kind == REG_DWORD:
        return struct.unpack('<I', data[:4].ljust(4, b'\x00'))[0]

    if kind == REG_DWORD_BIG_ENDIAN:
        return struct.unpack('>I', data[:4].ljust(4, b'\x00'))[0]

    if kind == REG_QWORD:
        return struct.unpack('<Q', data[:8].ljust(8, b'\x00'))[0]

    return data.hex()


def _unicode_string(ql: Qiling, pointer: int) -> str:
    length = ql.mem.read_ptr(pointer, 2)
    buffer = ql.mem.read_ptr(pointer + 8, 8)

    return bytes(ql.mem.read(buffer, length)).decode('utf-16le')


def _key_of(ql: Qiling, value: int) -> tuple[int, Optional[NtKey]]:
    """Find the key a handle refers to: returns (status, key)"""

    handle = lookup_handle(ql, value)

    if handle is None:
        return STATUS_INVALID_HANDLE, None

    if not isinstance(handle.obj, NtKey):
        return STATUS_OBJECT_TYPE_MISMATCH, None

    if not ql.os.registry_manager.key_exists(handle.obj.path):
        return STATUS_KEY_DELETED, None

    return STATUS_SUCCESS, handle.obj


def _resolve(ql: Qiling, attributes: int) -> tuple[int, Optional[str], Optional[str]]:
    """Decode OBJECT_ATTRIBUTES into (status, manager path, nt name)"""

    # OBJECT_ATTRIBUTES: Length, RootDirectory, ObjectName, ...
    root = ql.mem.read_ptr(attributes + 8, 8)
    name = _unicode_string(ql, ql.mem.read_ptr(attributes + 0x10, 8))

    if root:
        status, parent = _key_of(ql, root)

        if parent is None:
            return status, None, None

        relative = '\\'.join(part for part in name.split('\\') if part)

        return STATUS_SUCCESS, '\\'.join(filter(None, (parent.path, relative))), '\\'.join(filter(None, (parent.nt_name, relative)))

    path = _manager_path(name)

    if path is None:
        return STATUS_OBJECT_NAME_NOT_FOUND, None, None

    return STATUS_SUCCESS, path, name


def _new_key_handle(ql: Qiling, handle_ptr: int, access: int, path: str, nt_name: str) -> None:
    handle = Handle(obj=NtKey(path, nt_name), name=nt_name, permissions=access)
    ql.os.handle_manager.append(handle)

    ql.mem.write_ptr(handle_ptr, handle.id, 8)


def nt_open_key(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtOpenKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes); NtOpenKeyEx has the same
    arguments, and options that mean nothing here"""

    status, path, nt_name = _resolve(ql, args[2])

    if path is None:
        return status

    if not ql.os.registry_manager.key_exists(path):
        return STATUS_OBJECT_NAME_NOT_FOUND

    _new_key_handle(ql, args[0], args[1] & 0xffffffff, path, nt_name)

    return STATUS_SUCCESS


def nt_create_key(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtCreateKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, ULONG TitleIndex,
    PUNICODE_STRING Class, ULONG CreateOptions, PULONG Disposition)"""

    status, path, nt_name = _resolve(ql, args[2])

    if path is None:
        return status

    manager = ql.os.registry_manager

    if manager.key_exists(path):
        disposition = REG_OPENED_EXISTING_KEY

    else:
        parent = path.rpartition('\\')[0]

        if not parent or not manager.key_exists(parent):
            return STATUS_OBJECT_NAME_NOT_FOUND

        manager.regconf.create(path)
        disposition = REG_CREATED_NEW_KEY

    _new_key_handle(ql, args[0], args[1] & 0xffffffff, path, nt_name)

    if args[6]:
        ql.mem.write_ptr(args[6], disposition, 4)

    return STATUS_SUCCESS


def _write_result(ql: Qiling, buffer: int, length: int, result_length: int, data: bytes, header_size: int) -> int:
    """Hand back information: all of it if it fits, otherwise as much as there is room for"""

    if result_length:
        ql.mem.write_ptr(result_length, len(data), 4)

    if length < header_size:
        return STATUS_BUFFER_TOO_SMALL

    ql.mem.write(buffer, data[:length])

    return STATUS_SUCCESS if length >= len(data) else STATUS_BUFFER_OVERFLOW


def _value_information(info_class: int, name: str, kind: int, data: bytes) -> Optional[tuple[bytes, int]]:
    """Returns (information, size of its fixed part), or None for an unsupported class"""

    encoded = name.encode('utf-16le')

    if info_class == KEY_VALUE_BASIC_INFORMATION:
        return struct.pack('<III', 0, kind, len(encoded)) + encoded, 12

    if info_class == KEY_VALUE_PARTIAL_INFORMATION:
        return struct.pack('<III', 0, kind, len(data)) + data, 12

    if info_class == KEY_VALUE_FULL_INFORMATION:
        # the name, then the data on an 8 byte boundary
        data_offset = (20 + len(encoded) + 7) & ~7
        padding = b'\x00' * (data_offset - 20 - len(encoded))

        return struct.pack('<IIIII', 0, kind, data_offset, len(data), len(encoded)) + encoded + padding + data, 20

    return None


def nt_query_value_key(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryValueKey(HANDLE Key, PUNICODE_STRING ValueName, KEY_VALUE_INFORMATION_CLASS Class, PVOID Information,
    ULONG Length, PULONG ResultLength)"""

    status, key = _key_of(ql, args[0])

    if key is None:
        return status

    wanted = _unicode_string(ql, args[1]).casefold()
    found = next((entry for entry in ql.os.registry_manager.values(key.path) if entry[0].casefold() == wanted), None)

    if found is None:
        return STATUS_OBJECT_NAME_NOT_FOUND

    name, kind, value = found
    information = _value_information(args[2] & 0xffffffff, name, kind, _encode(kind, value))

    if information is None:
        return STATUS_INVALID_INFO_CLASS

    return _write_result(ql, args[3], args[4] & 0xffffffff, args[5], *information)


def nt_enumerate_value_key(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtEnumerateValueKey(HANDLE Key, ULONG Index, KEY_VALUE_INFORMATION_CLASS Class, PVOID Information, ULONG Length, PULONG ResultLength)"""

    status, key = _key_of(ql, args[0])

    if key is None:
        return status

    values = ql.os.registry_manager.values(key.path)
    index = args[1] & 0xffffffff

    info_class = args[2] & 0xffffffff

    if info_class not in (KEY_VALUE_BASIC_INFORMATION, KEY_VALUE_FULL_INFORMATION, KEY_VALUE_PARTIAL_INFORMATION):
        return STATUS_INVALID_INFO_CLASS

    if index >= len(values):
        return STATUS_NO_MORE_ENTRIES

    name, kind, value = values[index]

    return _write_result(ql, args[3], args[4] & 0xffffffff, args[5], *_value_information(info_class, name, kind, _encode(kind, value)))


def nt_enumerate_key(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtEnumerateKey(HANDLE Key, ULONG Index, KEY_INFORMATION_CLASS Class, PVOID Information, ULONG Length, PULONG ResultLength)"""

    status, key = _key_of(ql, args[0])

    if key is None:
        return status

    info_class = args[2] & 0xffffffff

    if info_class not in (KEY_BASIC_INFORMATION, KEY_NODE_INFORMATION):
        return STATUS_INVALID_INFO_CLASS

    names = ql.os.registry_manager.subkey_names(key.path)
    index = args[1] & 0xffffffff

    if index >= len(names):
        return STATUS_NO_MORE_ENTRIES

    encoded = names[index].encode('utf-16le')

    if info_class == KEY_NODE_INFORMATION:
        # KEY_NODE_INFORMATION: last write time, title index, where the class is (after the name) and how long it is (not at all), name length, name
        return _write_result(ql, args[3], args[4] & 0xffffffff, args[5], struct.pack('<QIIII', 0, 0, 20 + len(encoded), 0, len(encoded)) + encoded, 20)

    # KEY_BASIC_INFORMATION: last write time, title index, name length, name
    return _write_result(ql, args[3], args[4] & 0xffffffff, args[5], struct.pack('<QII', 0, 0, len(encoded)) + encoded, 16)


def nt_query_key(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryKey(HANDLE Key, KEY_INFORMATION_CLASS Class, PVOID Information, ULONG Length, PULONG ResultLength)

    Basic, full, name and cached information; the last write time is not kept, so it is zero."""

    status, key = _key_of(ql, args[0])

    if key is None:
        return status

    info_class, buffer, length, result_length = args[1] & 0xffffffff, args[2], args[3] & 0xffffffff, args[4]

    manager = ql.os.registry_manager

    if info_class == KEY_NAME_INFORMATION:
        encoded = key.nt_name.encode('utf-16le')

        return _write_result(ql, buffer, length, result_length, struct.pack('<I', len(encoded)) + encoded, 4)

    if info_class == KEY_BASIC_INFORMATION:
        encoded = key.path.rsplit('\\', 1)[-1].encode('utf-16le')

        return _write_result(ql, buffer, length, result_length, struct.pack('<QII', 0, 0, len(encoded)) + encoded, 16)

    if info_class == KEY_NODE_INFORMATION:
        encoded = key.path.rsplit('\\', 1)[-1].encode('utf-16le')

        return _write_result(ql, buffer, length, result_length, struct.pack('<QIIII', 0, 0, 20 + len(encoded), 0, len(encoded)) + encoded, 20)

    if info_class not in (KEY_FULL_INFORMATION, KEY_CACHED_INFORMATION):
        return STATUS_INVALID_INFO_CLASS

    subkeys = manager.subkey_names(key.path)
    values = manager.values(key.path)

    longest_subkey = max((len(name) for name in subkeys), default=0) * 2
    longest_value_name = max((len(name) for name, _, _ in values), default=0) * 2
    longest_data = max((len(_encode(kind, value)) for _, kind, value in values), default=0)

    if info_class == KEY_FULL_INFORMATION:
        # last write time, title index, where the class is and how long it is (there is none), counts and the longest of everything
        data = struct.pack('<QIIIIIIIII', 0, 0, 0x2c, 0, len(subkeys), longest_subkey, 0, len(values), longest_value_name, longest_data)

        return _write_result(ql, buffer, length, result_length, data, len(data))

    encoded = key.path.rsplit('\\', 1)[-1].encode('utf-16le')
    data = struct.pack('<QIIIIIII', 0, 0, len(subkeys), longest_subkey, len(values), longest_value_name, longest_data, len(encoded)) + encoded

    return _write_result(ql, buffer, length, result_length, data, 36)


def nt_set_value_key(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtSetValueKey(HANDLE Key, PUNICODE_STRING ValueName, ULONG TitleIndex, ULONG Type, PVOID Data, ULONG DataSize)"""

    status, key = _key_of(ql, args[0])

    if key is None:
        return status

    name, kind, size = _unicode_string(ql, args[1]), args[3] & 0xffffffff, args[5] & 0xffffffff

    if kind not in REG_TYPES:
        return STATUS_INVALID_PARAMETER

    value = _decode(kind, bytes(ql.mem.read(args[4], size)) if size else b'')

    regconf = ql.os.registry_manager.regconf
    canonical = regconf.canonical_key(key.path) or key.path

    # a value name that differs only by case is the same value
    folded = name.casefold()
    old = next((existing for existing, _, _ in regconf.values(canonical) if existing.casefold() == folded), name)

    if old != name:
        regconf.delete(canonical, old)

    regconf.write(canonical, name, kind, value)

    return STATUS_SUCCESS


def nt_delete_key(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtDeleteKey(HANDLE Key)"""

    status, key = _key_of(ql, args[0])

    if key is None:
        return status

    manager = ql.os.registry_manager

    # the hives are read only
    if manager.hive_has_key(key.path):
        return STATUS_ACCESS_DENIED

    if manager.subkey_names(key.path):
        return STATUS_CANNOT_DELETE

    manager.regconf.remove_key(key.path)

    return STATUS_SUCCESS


def nt_notify_change_key(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtNotifyChangeKey(HANDLE Key, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    ULONG CompletionFilter, BOOLEAN WatchTree, PVOID Buffer, ULONG BufferSize, BOOLEAN Asynchronous)

    Only the process itself changes the registry, and it is not told about it: an asynchronous request is accepted and stays
    pending, its event never signaled. A synchronous one would wait for ever, so it is not supported."""

    status, _ = _key_of(ql, args[0])

    if status != STATUS_SUCCESS:
        return status

    if not args[9] & 0xff:
        return STATUS_NOT_IMPLEMENTED

    return STATUS_PENDING


def register(backend: PythonBackend) -> None:
    backend.register('NtOpenKey')(nt_open_key)
    backend.register('NtOpenKeyEx')(nt_open_key)
    backend.register('NtCreateKey')(nt_create_key)
    backend.register('NtQueryValueKey')(nt_query_value_key)
    backend.register('NtEnumerateValueKey')(nt_enumerate_value_key)
    backend.register('NtEnumerateKey')(nt_enumerate_key)
    backend.register('NtSetValueKey')(nt_set_value_key)
    backend.register('NtDeleteKey')(nt_delete_key)
    backend.register('NtNotifyChangeKey')(nt_notify_change_key)
    backend.register('NtQueryKey')(nt_query_key)
