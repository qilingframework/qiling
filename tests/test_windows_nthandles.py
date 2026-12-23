#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import struct
import sys
import unittest

sys.path.append("..")

from qiling import Qiling
from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
from qiling.os.windows.const import STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS
from qiling.os.windows.handle import Handle, HandleManager
from qiling.os.windows.nthandles import (
    DUPLICATE_CLOSE_SOURCE,
    DUPLICATE_SAME_ACCESS,
    OBJECT_BASIC_INFORMATION,
    OBJECT_NAME_INFORMATION,
    NtDirectoryObject,
    STATUS_INVALID_INFO_CLASS,
    register
)
from qiling.os.windows.ntsyscall import NtSyscallDispatcher, NtSyscallTable, PythonBackend

NTCLOSE = 0x16
NTDUPLICATEOBJECT = 0x3c
NTQUERYOBJECT = 0x10
NTOPENDIRECTORY = 0x58

TABLE = {NTCLOSE: 'NtClose', NTDUPLICATEOBJECT: 'NtDuplicateObject', NTQUERYOBJECT: 'NtQueryObject', NTOPENDIRECTORY: 'NtOpenDirectoryObject'}

CURRENT_PROCESS = 0xffffffffffffffff     # pseudo handle -1
CURRENT_THREAD  = 0xfffffffffffffffe     # pseudo handle -2


class NtHandlesTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"

    DATA = 0x140000800     # inside the shellcode memory
    STACK = 0x140000400

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling(code=b'\x90' * 8, rootfs=cls.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)

    def setUp(self) -> None:
        self.ql.os.handle_manager = HandleManager()
        self.manager = self.ql.os.handle_manager

        backend = PythonBackend()
        register(backend)
        self.dispatcher = NtSyscallDispatcher(NtSyscallTable(TABLE), backend)

        self.ql.mem.write(self.DATA, b'\xcc' * 0x200)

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

    def new_handle(self, **kwargs) -> Handle:
        handle = Handle(**kwargs)
        self.manager.append(handle)

        return handle

    # NtClose

    def test_close_removes_the_handle(self):
        handle = self.new_handle(obj='object')

        self.assertEqual(self.syscall(NTCLOSE, handle.id), STATUS_SUCCESS)
        self.assertIsNone(self.manager.get(handle.id))

    def test_closing_a_handle_twice_is_rejected(self):
        handle = self.new_handle(obj='object')

        self.syscall(NTCLOSE, handle.id)

        self.assertEqual(self.syscall(NTCLOSE, handle.id), STATUS_INVALID_HANDLE)

    def test_closing_an_unknown_handle_is_rejected(self):
        self.assertEqual(self.syscall(NTCLOSE, 0x1234), STATUS_INVALID_HANDLE)

    def test_closing_a_pseudo_handle_succeeds_and_changes_nothing(self):
        before = dict(self.manager.handles)

        for pseudo in (CURRENT_PROCESS, CURRENT_THREAD):
            self.assertEqual(self.syscall(NTCLOSE, pseudo), STATUS_SUCCESS)

        self.assertEqual(self.manager.handles, before)

    def test_predefined_handles_cannot_be_closed(self):
        # the standard streams and the registry roots are not kernel handles, the api emulation relies on them
        for handle_id in (0xfffffff5, 0x80000002):
            self.assertEqual(self.syscall(NTCLOSE, handle_id), STATUS_INVALID_HANDLE)
            self.assertIsNotNone(self.manager.get(handle_id), hex(handle_id))

    # NtDuplicateObject

    def duplicate(self, source: int, options: int = 0, access: int = 0, process: int = CURRENT_PROCESS) -> int:
        # (src process, src handle, dst process, &dst handle, access, attributes, options)
        return self.syscall(NTDUPLICATEOBJECT, process, source, CURRENT_PROCESS, self.DATA, stack=(access, 0, options))

    def duplicated_id(self) -> int:
        return self.ql.mem.read_ptr(self.DATA, 8)

    def test_duplicate_makes_a_distinct_handle_to_the_same_object(self):
        source = self.new_handle(obj='object', name='\\Name')

        self.assertEqual(self.duplicate(source.id), STATUS_SUCCESS)

        copy = self.manager.get(self.duplicated_id())

        self.assertIsNotNone(copy)
        self.assertNotEqual(copy.id, source.id)
        self.assertIs(copy.obj, source.obj)
        self.assertEqual(copy.name, source.name)
        self.assertIs(self.manager.get(source.id), source)

    def test_duplicating_twice_gives_different_handles(self):
        source = self.new_handle(obj='object')

        self.duplicate(source.id)
        first = self.duplicated_id()
        self.duplicate(source.id)

        self.assertNotEqual(first, self.duplicated_id())

    def test_duplicate_can_close_the_source(self):
        source = self.new_handle(obj='object')

        self.assertEqual(self.duplicate(source.id, DUPLICATE_CLOSE_SOURCE), STATUS_SUCCESS)

        self.assertIsNone(self.manager.get(source.id))
        self.assertIsNotNone(self.manager.get(self.duplicated_id()))

    def test_duplicate_access_is_requested_or_the_same_as_the_source(self):
        source = self.new_handle(obj='object', permissions=0x1234)

        self.duplicate(source.id, access=0x20)
        self.assertEqual(self.manager.get(self.duplicated_id()).permissions, 0x20)

        self.duplicate(source.id, DUPLICATE_SAME_ACCESS, access=0x20)
        self.assertEqual(self.manager.get(self.duplicated_id()).permissions, 0x1234)

    def test_duplicating_an_invalid_handle_leaves_the_target_alone(self):
        self.assertEqual(self.duplicate(0x1234), STATUS_INVALID_HANDLE)
        self.assertEqual(self.ql.mem.read(self.DATA, 4), b'\xcc' * 4)

    def test_duplicating_from_another_process_is_rejected(self):
        source = self.new_handle(obj='object')

        self.assertEqual(self.duplicate(source.id, process=0x4321), STATUS_INVALID_HANDLE)

    # NtQueryObject

    def query(self, handle: int, info_class: int, length: int = 0x100) -> int:
        # (handle, class, buffer, length, &return length); the return length goes just after the buffer
        return self.syscall(NTQUERYOBJECT, handle, info_class, self.DATA, length, stack=(self.DATA + 0x180,))

    def return_length(self) -> int:
        return self.ql.mem.read_ptr(self.DATA + 0x180, 4)

    def test_query_basic_information_reports_access_and_a_single_handle(self):
        handle = self.new_handle(obj='object', permissions=0x1f0003)

        self.assertEqual(self.query(handle.id, OBJECT_BASIC_INFORMATION), STATUS_SUCCESS)

        attributes, access, handle_count = struct.unpack('<III', bytes(self.ql.mem.read(self.DATA, 12)))

        self.assertEqual(access, 0x1f0003)
        self.assertEqual(handle_count, 1)
        self.assertEqual(self.return_length(), 0x38)

    def test_query_name_information_returns_a_unicode_string(self):
        handle = self.new_handle(obj='object', name='\\Device\\Thing')

        self.assertEqual(self.query(handle.id, OBJECT_NAME_INFORMATION), STATUS_SUCCESS)

        length, maximum, _, buffer = struct.unpack('<HHIQ', bytes(self.ql.mem.read(self.DATA, 16)))
        name = '\\Device\\Thing'

        self.assertEqual(length, len(name) * 2)
        self.assertEqual(bytes(self.ql.mem.read(buffer, length)).decode('utf-16le'), name)
        self.assertEqual(self.return_length(), 16 + len(name) * 2 + 2)

    def test_query_with_a_small_buffer_reports_the_size_needed(self):
        handle = self.new_handle(obj='object', name='\\Device\\Thing')

        self.assertEqual(self.query(handle.id, OBJECT_NAME_INFORMATION, length=8), STATUS_INFO_LENGTH_MISMATCH)
        self.assertEqual(self.return_length(), 16 + len('\\Device\\Thing') * 2 + 2)

    def test_query_rejects_unknown_classes_and_handles(self):
        handle = self.new_handle(obj='object')

        self.assertEqual(self.query(handle.id, 0x7f), STATUS_INVALID_INFO_CLASS)
        self.assertEqual(self.query(0x1234, OBJECT_BASIC_INFORMATION), STATUS_INVALID_HANDLE)


    def test_the_directories_of_the_object_namespace_open_and_others_are_not_found(self):
        def open_directory(name: str) -> int:
            encoded = name.encode('utf-16le')
            self.ql.mem.write(self.DATA + 0x100, encoded)
            self.ql.mem.write(self.DATA + 0x80, struct.pack('<HHIQ', len(encoded), len(encoded), 0, self.DATA + 0x100))
            self.ql.mem.write(self.DATA + 0x40, struct.pack('<IIQQ', 0x30, 0, 0, self.DATA + 0x80) + b'\x00' * 16)

            return self.syscall(NTOPENDIRECTORY, self.DATA, 0x3, self.DATA + 0x40)

        for name in ('\\BaseNamedObjects', '\\baseNamedObjects\\', '\\RPC Control', '\\'):
            self.assertEqual(open_directory(name), STATUS_SUCCESS, name)

            handle = self.manager.get(self.ql.mem.read_ptr(self.DATA, 8))
            self.assertIsInstance(handle.obj, NtDirectoryObject)

        self.assertEqual(open_directory('\\NoSuchDirectory'), STATUS_OBJECT_NAME_NOT_FOUND)

        # closing it is closing any handle
        self.assertEqual(self.syscall(NTCLOSE, handle.id), STATUS_SUCCESS)


if __name__ == "__main__":
    unittest.main()
