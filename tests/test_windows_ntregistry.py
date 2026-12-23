#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import json
import os
import struct
import sys
import tempfile
import unittest

sys.path.append("..")

from qiling import Qiling
from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
from qiling.os.windows.const import (
    STATUS_ACCESS_DENIED,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_INFO_CLASS,
    STATUS_NOT_IMPLEMENTED,
    STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_PENDING,
    STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_SUCCESS
)
from qiling.os.windows.handle import Handle, HandleManager
from qiling.os.windows.ntregistry import (
    KEY_BASIC_INFORMATION,
    KEY_VALUE_BASIC_INFORMATION,
    KEY_VALUE_FULL_INFORMATION,
    KEY_VALUE_PARTIAL_INFORMATION,
    REG_CREATED_NEW_KEY,
    REG_OPENED_EXISTING_KEY,
    STATUS_BUFFER_OVERFLOW,
    STATUS_BUFFER_TOO_SMALL,
    STATUS_CANNOT_DELETE,
    STATUS_KEY_DELETED,
    STATUS_NO_MORE_ENTRIES,
    register
)
from qiling.os.windows.registry import RegConf
from qiling.os.windows.ntsyscall import NtSyscallDispatcher, NtSyscallTable, PythonBackend

NTOPENKEY        = 0x12
NTCREATEKEY      = 0x1d
NTQUERYVALUEKEY  = 0x17
NTSETVALUEKEY    = 0x60
NTENUMERATEKEY   = 0x32
NTENUMERATEVALUE = 0x13
NTDELETEKEY      = 0x40
NTOPENKEYEX      = 0x6a
NTNOTIFYKEY      = 0x2e
NTQUERYKEY       = 0x16

TABLE = {
    NTOPENKEY        : 'NtOpenKey',
    NTCREATEKEY      : 'NtCreateKey',
    NTQUERYVALUEKEY  : 'NtQueryValueKey',
    NTSETVALUEKEY    : 'NtSetValueKey',
    NTENUMERATEKEY   : 'NtEnumerateKey',
    NTENUMERATEVALUE : 'NtEnumerateValueKey',
    NTDELETEKEY      : 'NtDeleteKey',
    NTOPENKEYEX      : 'NtOpenKeyEx',
    NTNOTIFYKEY      : 'NtNotifyChangeKey',
    NTQUERYKEY       : 'NtQueryKey'
}

REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ, REG_QWORD = 1, 2, 3, 4, 7, 11

# a key of the user hive that the test rootfs ships with
USER_KEY = '\\Registry\\User\\S-1-5-21-1-2-3-1000\\Environment'
OWN = '\\Registry\\Machine\\SOFTWARE\\QilingTest'


class NtRegistryTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"

    STACK = 0x140000400
    SCRATCH = 0x140001000

    HANDLE = SCRATCH
    ATTRS  = SCRATCH + 0x40
    USTR   = SCRATCH + 0x80
    NAME   = SCRATCH + 0x100
    VNAME_USTR = SCRATCH + 0x1c0
    VNAME  = SCRATCH + 0x200
    DISP   = SCRATCH + 0x300
    RESULT = SCRATCH + 0x310
    DATA   = SCRATCH + 0x400
    OUT    = SCRATCH + 0x800

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling(code=b'\x90' * 8, rootfs=cls.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)

    def setUp(self) -> None:
        self.ql.os.handle_manager = HandleManager()
        self.manager = self.ql.os.handle_manager

        # the hive of the rootfs is read only for these tests, what they write goes to a throwaway overlay
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.registry = self.ql.os.registry_manager
        self.registry.regconf = RegConf(os.path.join(self.tmp.name, 'overlay.json'))

        backend = PythonBackend()
        register(backend)
        self.dispatcher = NtSyscallDispatcher(NtSyscallTable(TABLE), backend)

    def syscall(self, number: int, *args: int, stack: tuple[int, ...] = ()) -> int:
        regs = self.ql.arch.regs
        regs.eax = number

        for name, value in zip(('r10', 'rdx', 'r8', 'r9'), args):
            regs.write(name, value)

        regs.rsp = self.STACK

        for i, value in enumerate(stack):
            self.ql.mem.write_ptr(self.STACK + 0x28 + i * 8, value)

        self.dispatcher(self.ql)

        return regs.eax

    def attributes(self, name: str, root: int = 0) -> int:
        encoded = name.encode('utf-16le')

        self.ql.mem.write(self.NAME, encoded)
        self.ql.mem.write(self.USTR, struct.pack('<HHIQ', len(encoded), len(encoded) + 2, 0, self.NAME))
        self.ql.mem.write(self.ATTRS, struct.pack('<IIQQIIQQ', 0x30, 0, root, self.USTR, 0x40, 0, 0, 0))

        return self.ATTRS

    def value_name(self, name: str) -> int:
        encoded = name.encode('utf-16le')

        self.ql.mem.write(self.VNAME, encoded)
        self.ql.mem.write(self.VNAME_USTR, struct.pack('<HHIQ', len(encoded), len(encoded) + 2, 0, self.VNAME))

        return self.VNAME_USTR

    def open(self, name: str, root: int = 0) -> int:
        return self.syscall(NTOPENKEY, self.HANDLE, 0xf003f, self.attributes(name, root))

    def create(self, name: str, root: int = 0) -> int:
        return self.syscall(NTCREATEKEY, self.HANDLE, 0xf003f, self.attributes(name, root), 0, stack=(0, 0, self.DISP))

    def key(self) -> int:
        return self.ql.mem.read_ptr(self.HANDLE, 8)

    def disposition(self) -> int:
        return self.ql.mem.read_ptr(self.DISP, 4)

    def new_key(self, name: str = OWN) -> int:
        self.assertEqual(self.create(name), STATUS_SUCCESS)

        return self.key()

    def set_value(self, key: int, name: str, kind: int, data: bytes) -> int:
        self.ql.mem.write(self.DATA, data)

        return self.syscall(NTSETVALUEKEY, key, self.value_name(name), 0, kind, stack=(self.DATA, len(data)))

    def query_value(self, key: int, name: str, info_class: int = KEY_VALUE_PARTIAL_INFORMATION, length: int = 0x200) -> int:
        return self.syscall(NTQUERYVALUEKEY, key, self.value_name(name), info_class, self.OUT, stack=(length, self.RESULT))

    def result_length(self) -> int:
        return self.ql.mem.read_ptr(self.RESULT, 4)

    def partial(self) -> tuple[int, bytes]:
        _, kind, length = struct.unpack('<III', bytes(self.ql.mem.read(self.OUT, 12)))

        return kind, bytes(self.ql.mem.read(self.OUT + 12, length))

    # opening and creating

    def test_open_a_key_of_the_hive(self):
        self.assertEqual(self.open(USER_KEY), STATUS_SUCCESS)
        self.assertIsNotNone(self.manager.get(self.key()))

    def test_a_change_notification_is_accepted_and_stays_pending(self):
        self.assertEqual(self.open(USER_KEY), STATUS_SUCCESS)
        key = self.key()

        # (Key, Event, Apc, ApcContext, IoStatusBlock, Filter, WatchTree, Buffer, BufferSize, Asynchronous)
        notify = lambda handle, asynchronous: self.syscall(NTNOTIFYKEY, handle, 0, 0, 0, stack=(self.OUT, 0xf, 1, 0, 0, asynchronous))

        self.assertEqual(notify(key, 1), STATUS_PENDING)
        self.assertEqual(notify(key, 0), STATUS_NOT_IMPLEMENTED)
        self.assertEqual(notify(0x4321, 1), STATUS_INVALID_HANDLE)

    def test_open_key_ex_opens_like_open_key_and_ignores_its_options(self):
        self.create('\\Registry\\Machine\\Software\\Ex')

        self.assertEqual(self.syscall(NTOPENKEYEX, self.HANDLE, 0xf003f, self.attributes('\\Registry\\Machine\\Software\\Ex'), 0x20), STATUS_SUCCESS)
        self.assertEqual(self.syscall(NTOPENKEYEX, self.HANDLE, 0xf003f, self.attributes('\\Registry\\Machine\\Software\\NoSuchEx'), 0), STATUS_OBJECT_NAME_NOT_FOUND)

    def test_open_is_case_insensitive(self):
        self.assertEqual(self.open(USER_KEY.upper()), STATUS_SUCCESS)

    def test_open_a_missing_key(self):
        self.assertEqual(self.open('\\Registry\\Machine\\SOFTWARE\\NoSuchKey'), STATUS_OBJECT_NAME_NOT_FOUND)

    def test_only_the_registry_namespace_is_supported(self):
        self.assertEqual(self.open('\\Device\\Foo'), STATUS_OBJECT_NAME_NOT_FOUND)

    def test_hives_and_roots_can_be_opened(self):
        for name in ('\\Registry\\Machine', '\\Registry\\Machine\\SOFTWARE', '\\Registry\\Machine\\software'):
            self.assertEqual(self.open(name), STATUS_SUCCESS, name)

    def test_create_makes_a_new_key_and_reports_it(self):
        self.assertEqual(self.create(OWN), STATUS_SUCCESS)
        self.assertEqual(self.disposition(), REG_CREATED_NEW_KEY)

        self.assertEqual(self.create(OWN), STATUS_SUCCESS)
        self.assertEqual(self.disposition(), REG_OPENED_EXISTING_KEY)

        self.assertEqual(self.open(OWN), STATUS_SUCCESS)

    def test_create_is_found_whatever_the_case(self):
        self.create(OWN)

        self.assertEqual(self.open(OWN.lower()), STATUS_SUCCESS)
        self.create(OWN.upper())
        self.assertEqual(self.disposition(), REG_OPENED_EXISTING_KEY)

    def test_names_can_be_relative_to_a_key_handle(self):
        parent = self.new_key()

        self.assertEqual(self.create('Child', root=parent), STATUS_SUCCESS)
        self.assertEqual(self.open(OWN + '\\Child'), STATUS_SUCCESS)

    def test_a_relative_name_needs_a_key_as_root(self):
        plain = Handle(obj='not a key')
        self.manager.append(plain)

        self.assertEqual(self.open('Child', root=plain.id), STATUS_OBJECT_TYPE_MISMATCH)
        self.assertEqual(self.open('Child', root=0x1234), STATUS_INVALID_HANDLE)

    # values

    def test_a_value_of_the_hive_is_read(self):
        self.open(USER_KEY)

        self.assertEqual(self.query_value(self.key(), 'TEMP'), STATUS_SUCCESS)

        kind, data = self.partial()
        self.assertEqual(kind, REG_EXPAND_SZ)
        self.assertTrue(data.decode('utf-16le').rstrip('\x00'))

    def test_value_names_are_case_insensitive(self):
        self.open(USER_KEY)

        self.assertEqual(self.query_value(self.key(), 'temp'), STATUS_SUCCESS)

    def test_what_is_set_can_be_queried_back(self):
        key = self.new_key()

        for kind, data in (
            (REG_SZ,       'text'.encode('utf-16le') + b'\x00\x00'),
            (REG_DWORD,    struct.pack('<I', 0x1234)),
            (REG_QWORD,    struct.pack('<Q', 0x1122334455667788)),
            (REG_BINARY,   b'\x00\x01\x02\xff'),
            (REG_MULTI_SZ, 'one\x00two\x00\x00'.encode('utf-16le')),
        ):
            with self.subTest(kind=kind):
                self.assertEqual(self.set_value(key, 'Value', kind, data), STATUS_SUCCESS)
                self.assertEqual(self.query_value(key, 'Value'), STATUS_SUCCESS)

                self.assertEqual(self.partial(), (kind, data))

    def test_values_survive_saving_the_registry(self):
        key = self.new_key()
        self.set_value(key, 'Binary', REG_BINARY, b'\x00\xff')
        self.set_value(key, 'Number', REG_DWORD, struct.pack('<I', 7))

        path = os.path.join(self.tmp.name, 'saved.json')
        self.registry.regconf.save(path)

        with open(path) as f:
            json.load(f)

        self.registry.regconf = RegConf(path)

        self.open(OWN)
        self.query_value(self.key(), 'Binary')
        self.assertEqual(self.partial(), (REG_BINARY, b'\x00\xff'))

    def test_a_missing_value(self):
        key = self.new_key()

        self.assertEqual(self.query_value(key, 'Missing'), STATUS_OBJECT_NAME_NOT_FOUND)

    def test_basic_and_full_information(self):
        key = self.new_key()
        data = struct.pack('<I', 0xdead)
        self.set_value(key, 'Name', REG_DWORD, data)

        self.assertEqual(self.query_value(key, 'Name', KEY_VALUE_BASIC_INFORMATION), STATUS_SUCCESS)
        _, kind, name_length = struct.unpack('<III', bytes(self.ql.mem.read(self.OUT, 12)))
        self.assertEqual((kind, bytes(self.ql.mem.read(self.OUT + 12, name_length)).decode('utf-16le')), (REG_DWORD, 'Name'))

        self.assertEqual(self.query_value(key, 'Name', KEY_VALUE_FULL_INFORMATION), STATUS_SUCCESS)
        _, kind, data_offset, data_length, name_length = struct.unpack('<IIIII', bytes(self.ql.mem.read(self.OUT, 20)))
        self.assertEqual((kind, data_length), (REG_DWORD, 4))
        self.assertEqual(bytes(self.ql.mem.read(self.OUT + data_offset, 4)), data)

    def test_a_buffer_that_is_too_small_gets_the_size_needed(self):
        key = self.new_key()
        self.set_value(key, 'Name', REG_BINARY, b'x' * 100)

        # the header fits but not the data
        self.assertEqual(self.query_value(key, 'Name', length=20), STATUS_BUFFER_OVERFLOW)
        self.assertEqual(self.result_length(), 12 + 100)

        # not even the header does
        self.assertEqual(self.query_value(key, 'Name', length=4), STATUS_BUFFER_TOO_SMALL)
        self.assertEqual(self.result_length(), 12 + 100)

    def test_bad_classes_and_handles(self):
        key = self.new_key()
        self.set_value(key, 'Name', REG_DWORD, struct.pack('<I', 1))

        self.assertEqual(self.query_value(key, 'Name', info_class=0x7f), STATUS_INVALID_INFO_CLASS)
        self.assertEqual(self.query_value(0x1234, 'Name'), STATUS_INVALID_HANDLE)

        plain = Handle(obj='not a key')
        self.manager.append(plain)
        self.assertEqual(self.query_value(plain.id, 'Name'), STATUS_OBJECT_TYPE_MISMATCH)

    # information about a key

    def query_key(self, key: int, info_class: int, length: int = 0x200) -> int:
        return self.syscall(NTQUERYKEY, key, info_class, self.OUT, length, stack=(self.RESULT,))

    def test_the_information_of_a_key_counts_its_subkeys_and_values(self):
        key = self.new_key()
        self.create('child_a', root=key)
        self.create('longer_child', root=key)
        self.set_value(key, 'first', REG_SZ, 'one'.encode('utf-16le') + b'\x00\x00')
        self.set_value(key, 'second_value', REG_BINARY, b'\x01\x02\x03')

        # full: last write, title, class offset and length, subkeys, the longest name, the longest class, values, the longest name of a value and its data
        self.assertEqual(self.query_key(key, 2), STATUS_SUCCESS)
        full = struct.unpack('<QIIIIIIIII', bytes(self.ql.mem.read(self.OUT, 44)))

        self.assertEqual(full[4:], (2, len('longer_child') * 2, 0, 2, len('second_value') * 2, 8))

        # cached: the same counts and the name of the key
        self.assertEqual(self.query_key(key, 4), STATUS_SUCCESS)
        cached = struct.unpack('<QIIIIIII', bytes(self.ql.mem.read(self.OUT, 36)))

        self.assertEqual(cached[2:7], (2, len('longer_child') * 2, 2, len('second_value') * 2, 8))
        self.assertEqual(bytes(self.ql.mem.read(self.OUT + 36, cached[7])).decode('utf-16le'), OWN.rsplit('\\', 1)[-1])

    def test_the_name_of_a_key_is_its_nt_name_and_basic_information_has_the_last_component(self):
        key = self.new_key()

        self.assertEqual(self.query_key(key, 3), STATUS_SUCCESS)
        length = self.ql.mem.read_ptr(self.OUT, 4)
        self.assertEqual(bytes(self.ql.mem.read(self.OUT + 4, length)).decode('utf-16le').casefold(), OWN.casefold())

        self.assertEqual(self.query_key(key, 0), STATUS_SUCCESS)
        self.assertEqual(self.key_name(), OWN.rsplit('\\', 1)[-1])

    def test_a_key_query_reports_small_buffers_and_bad_requests(self):
        key = self.new_key()

        self.assertEqual(self.query_key(key, 2, length=8), STATUS_BUFFER_TOO_SMALL)
        self.assertEqual(self.query_key(key, 3, length=6), STATUS_BUFFER_OVERFLOW)
        self.assertEqual(self.query_key(key, 0x7f), STATUS_INVALID_INFO_CLASS)
        self.assertEqual(self.query_key(0x1234, 2), STATUS_INVALID_HANDLE)

    # enumeration

    def enumerate_key(self, key: int, index: int, length: int = 0x200) -> int:
        return self.syscall(NTENUMERATEKEY, key, index, KEY_BASIC_INFORMATION, self.OUT, stack=(length, self.RESULT))

    def key_name(self) -> str:
        _, _, name_length = struct.unpack('<QII', bytes(self.ql.mem.read(self.OUT, 16)))

        return bytes(self.ql.mem.read(self.OUT + 16, name_length)).decode('utf-16le')

    def test_subkeys_are_enumerated_until_there_are_no_more(self):
        key = self.new_key()
        self.create('b', root=key)
        self.create('a', root=key)
        key = self.new_key()

        names = []
        index = 0

        while self.enumerate_key(key, index) == STATUS_SUCCESS:
            names.append(self.key_name())
            index += 1

        self.assertEqual(sorted(names), ['a', 'b'])
        self.assertEqual(self.enumerate_key(key, index), STATUS_NO_MORE_ENTRIES)

    def test_subkeys_of_the_hive_are_enumerated(self):
        self.open('\\Registry\\User\\S-1-5-21-1-2-3-1000\\Keyboard Layout')

        names = []
        index = 0

        while self.enumerate_key(self.key(), index) == STATUS_SUCCESS:
            names.append(self.key_name())
            index += 1

        self.assertIn('Preload', names)

    def test_values_are_enumerated(self):
        key = self.new_key()
        self.set_value(key, 'One', REG_DWORD, struct.pack('<I', 1))
        self.set_value(key, 'Two', REG_DWORD, struct.pack('<I', 2))

        names = []

        for index in range(2):
            self.assertEqual(self.syscall(NTENUMERATEVALUE, key, index, KEY_VALUE_BASIC_INFORMATION, self.OUT, stack=(0x200, self.RESULT)), STATUS_SUCCESS)

            _, _, name_length = struct.unpack('<III', bytes(self.ql.mem.read(self.OUT, 12)))
            names.append(bytes(self.ql.mem.read(self.OUT + 12, name_length)).decode('utf-16le'))

        self.assertEqual(sorted(names), ['One', 'Two'])
        self.assertEqual(self.syscall(NTENUMERATEVALUE, key, 2, KEY_VALUE_BASIC_INFORMATION, self.OUT, stack=(0x200, self.RESULT)), STATUS_NO_MORE_ENTRIES)

    def test_enumeration_with_a_small_buffer(self):
        key = self.new_key()
        self.create('child', root=key)
        key = self.new_key()

        self.assertEqual(self.enumerate_key(key, 0, length=8), STATUS_BUFFER_TOO_SMALL)
        self.assertEqual(self.result_length(), 16 + len('child') * 2)

    # deleting

    def test_a_key_can_be_deleted(self):
        key = self.new_key()

        self.assertEqual(self.syscall(NTDELETEKEY, key), STATUS_SUCCESS)

        self.assertEqual(self.open(OWN), STATUS_OBJECT_NAME_NOT_FOUND)
        # what the handle refers to is gone
        self.assertEqual(self.set_value(key, 'Late', REG_DWORD, struct.pack('<I', 1)), STATUS_KEY_DELETED)

    def test_a_key_with_subkeys_cannot_be_deleted(self):
        key = self.new_key()
        self.create('child', root=key)

        self.assertEqual(self.syscall(NTDELETEKEY, key), STATUS_CANNOT_DELETE)

    def test_a_key_of_the_hive_cannot_be_deleted(self):
        self.open(USER_KEY)

        self.assertEqual(self.syscall(NTDELETEKEY, self.key()), STATUS_ACCESS_DENIED)
        self.assertEqual(self.open(USER_KEY), STATUS_SUCCESS)

    def test_enumerating_with_a_bad_class(self):
        key = self.new_key()

        self.assertEqual(self.syscall(NTENUMERATEKEY, key, 0, 0x7f, self.OUT, stack=(0x100, self.RESULT)), STATUS_INVALID_INFO_CLASS)
        self.assertEqual(self.syscall(NTENUMERATEKEY, 0x1234, 0, KEY_BASIC_INFORMATION, self.OUT, stack=(0x100, self.RESULT)), STATUS_INVALID_HANDLE)


if __name__ == "__main__":
    unittest.main()
