#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import os
import shutil
import struct
import sys
import unittest

sys.path.append("..")

from qiling import Qiling
from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
from qiling.os.windows.const import (
    STATUS_ACCESS_DENIED,
    STATUS_BUFFER_OVERFLOW,
    STATUS_NO_MORE_FILES,
    STATUS_NO_SUCH_FILE,
    STATUS_END_OF_FILE,
    STATUS_BUFFER_TOO_SMALL,
    STATUS_FILE_IS_A_DIRECTORY,
    STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER,
    STATUS_INVALID_DEVICE_REQUEST,
    STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_NOT_A_DIRECTORY,
    STATUS_NOT_IMPLEMENTED,
    STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_SUCCESS
)
from qiling.os.windows.handle import Handle, HandleManager
from qiling.extensions.pipe import SimpleOutStream
from qiling.os.windows.nthandles import nt_close
from qiling.os.windows.ntfile import (
    FILE_BASIC_INFORMATION,
    FILE_CREATE,
    FILE_CREATED,
    FILE_DIRECTORY_FILE,
    FILE_NON_DIRECTORY_FILE,
    FILE_OPEN,
    FILE_OPEN_IF,
    FILE_OPENED,
    FILE_OVERWRITE_IF,
    FILE_OVERWRITTEN,
    FILE_POSITION_INFORMATION,
    FILE_STANDARD_INFORMATION,
    FILE_SUPERSEDE,
    FILE_SUPERSEDED,
    FILE_ATTRIBUTE_DIRECTORY,
    FSCTL_GET_OBJECT_ID,
    GENERIC_READ,
    GENERIC_WRITE,
    FILE_BOTH_DIRECTORY_INFORMATION,
    FILE_DIRECTORY_INFORMATION,
    FILE_ID_BOTH_DIRECTORY_INFORMATION,
    FILE_NAMES_INFORMATION,
    NtDevice,
    NtStandardStream,
    register
)
from qiling.os.windows.ntsyscall import NtSyscallDispatcher, NtSyscallTable, PythonBackend

NTCREATEFILE = 0x55
NTOPENFILE   = 0x33
NTREADFILE   = 0x06
NTWRITEFILE  = 0x08
NTQUERYINFO  = 0x11
NTCLOSE      = 0x0f
NTFSCONTROL  = 0x4c
NTQUERYDIR   = 0x35
NTQUERYDIREX = 0x36
NTQUERYATTR  = 0x3d
NTQUERYFULL  = 0x13e
NTSETINFO    = 0x27

TABLE = {
    NTCREATEFILE : 'NtCreateFile',
    NTOPENFILE   : 'NtOpenFile',
    NTREADFILE   : 'NtReadFile',
    NTWRITEFILE  : 'NtWriteFile',
    NTQUERYINFO  : 'NtQueryInformationFile',
    NTCLOSE      : 'NtClose',
    NTFSCONTROL  : 'NtFsControlFile',
    NTQUERYDIR   : 'NtQueryDirectoryFile',
    NTQUERYDIREX : 'NtQueryDirectoryFileEx',
    NTQUERYATTR  : 'NtQueryAttributesFile',
    NTQUERYFULL  : 'NtQueryFullAttributesFile',
    NTSETINFO    : 'NtSetInformationFile'
}

TEST_DIR = 'C:\\Windows\\Temp\\qlnttest'


class NtFileTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"

    STACK = 0x140000400
    SCRATCH = 0x140001000

    # layout of the scratch memory
    HANDLE = SCRATCH
    IOSB   = SCRATCH + 0x10
    ATTRS  = SCRATCH + 0x40
    USTR   = SCRATCH + 0x80
    NAME   = SCRATCH + 0x100
    OFFSET = SCRATCH + 0x300
    DATA   = SCRATCH + 0x400
    INFO   = SCRATCH + 0x800

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling(code=b'\x90' * 8, rootfs=cls.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)

    def setUp(self) -> None:
        self.ql.os.handle_manager = HandleManager()
        self.manager = self.ql.os.handle_manager

        self.host_dir = self.ql.os.path.virtual_to_host_path(TEST_DIR)
        os.makedirs(self.host_dir, exist_ok=True)
        self.addCleanup(shutil.rmtree, self.host_dir, True)
        self.addCleanup(self.close_files)

        backend = PythonBackend()
        register(backend)
        backend.register('NtClose')(nt_close)
        self.dispatcher = NtSyscallDispatcher(NtSyscallTable(TABLE), backend)

    def close_files(self) -> None:
        for handle in list(self.manager.handles.values()):
            close = getattr(handle.obj, 'close', None)

            if close is not None and handle.id not in self.manager.predefined:
                close()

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

    def object_attributes(self, name: str, root: int = 0) -> int:
        encoded = name.encode('utf-16le')

        self.ql.mem.write(self.NAME, encoded)
        self.ql.mem.write(self.USTR, struct.pack('<HHIQ', len(encoded), len(encoded) + 2, 0, self.NAME))
        # OBJECT_ATTRIBUTES: length, root directory, object name, attributes, security descriptor and qos
        self.ql.mem.write(self.ATTRS, struct.pack('<IIQQIIQQ', 0x30, 0, root, self.USTR, 0x40, 0, 0, 0))

        return self.ATTRS

    def io_status(self) -> tuple[int, int]:
        return struct.unpack('<QQ', bytes(self.ql.mem.read(self.IOSB, 16)))

    def create(self, path: str, access: int = GENERIC_READ | GENERIC_WRITE, disposition: int = FILE_OPEN_IF, options: int = 0, root: int = 0) -> int:
        attrs = self.object_attributes(path, root)

        return self.syscall(NTCREATEFILE, self.HANDLE, access, attrs, self.IOSB, stack=(0, 0x80, 3, disposition, options, 0, 0))

    def open(self, path: str, access: int = GENERIC_READ, options: int = 0, root: int = 0) -> int:
        attrs = self.object_attributes(path, root)

        return self.syscall(NTOPENFILE, self.HANDLE, access, attrs, self.IOSB, stack=(3, options))

    def handle(self) -> int:
        return self.ql.mem.read_ptr(self.HANDLE, 8)

    def dos(self, name: str) -> str:
        return f'\\??\\{TEST_DIR}\\{name}'

    def host(self, name: str) -> str:
        return os.path.join(self.host_dir, name)

    def write(self, handle: int, data: bytes, offset=None) -> int:
        self.ql.mem.write(self.DATA, data)

        if offset is not None:
            self.ql.mem.write(self.OFFSET, struct.pack('<q', offset))

        return self.syscall(NTWRITEFILE, handle, 0, 0, 0, stack=(self.IOSB, self.DATA, len(data), self.OFFSET if offset is not None else 0, 0))

    def read(self, handle: int, length: int, offset=None) -> tuple[int, bytes]:
        if offset is not None:
            self.ql.mem.write(self.OFFSET, struct.pack('<q', offset))

        status = self.syscall(NTREADFILE, handle, 0, 0, 0, stack=(self.IOSB, self.DATA, length, self.OFFSET if offset is not None else 0, 0))
        _, count = self.io_status()

        return status, bytes(self.ql.mem.read(self.DATA, count))

    # creating and opening

    def test_create_a_new_file(self):
        self.assertEqual(self.create(self.dos('new.txt'), disposition=FILE_CREATE), STATUS_SUCCESS)

        self.assertEqual(self.io_status(), (STATUS_SUCCESS, FILE_CREATED))
        self.assertTrue(os.path.isfile(self.host('new.txt')))
        self.assertIsNotNone(self.manager.get(self.handle()))

    def test_creating_an_existing_file_collides(self):
        open(self.host('there.txt'), 'w').close()

        self.assertEqual(self.create(self.dos('there.txt'), disposition=FILE_CREATE), STATUS_OBJECT_NAME_COLLISION)

    def test_opening_a_missing_file_or_directory(self):
        self.assertEqual(self.open(self.dos('missing.txt')), STATUS_OBJECT_NAME_NOT_FOUND)
        self.assertEqual(self.open(f'\\??\\{TEST_DIR}\\nodir\\missing.txt'), STATUS_OBJECT_PATH_NOT_FOUND)

    def test_open_if_creates_and_then_opens(self):
        self.create(self.dos('maybe.txt'), disposition=FILE_OPEN_IF)
        self.assertEqual(self.io_status()[1], FILE_CREATED)

        self.create(self.dos('maybe.txt'), disposition=FILE_OPEN_IF)
        self.assertEqual(self.io_status()[1], FILE_OPENED)

    def test_overwrite_and_supersede_empty_the_file(self):
        for disposition, information in ((FILE_OVERWRITE_IF, FILE_OVERWRITTEN), (FILE_SUPERSEDE, FILE_SUPERSEDED)):
            with open(self.host('full.txt'), 'wb') as f:
                f.write(b'content')

            self.assertEqual(self.create(self.dos('full.txt'), disposition=disposition), STATUS_SUCCESS)

            self.assertEqual(self.io_status()[1], information)
            self.assertEqual(os.path.getsize(self.host('full.txt')), 0)

    def test_nt_open_file_opens_an_existing_file(self):
        with open(self.host('data.bin'), 'wb') as f:
            f.write(b'abc')

        self.assertEqual(self.open(self.dos('data.bin')), STATUS_SUCCESS)
        self.assertEqual(self.io_status(), (STATUS_SUCCESS, FILE_OPENED))

    def test_names_are_case_insensitive(self):
        self.create(self.dos('Mixed.TXT'), disposition=FILE_CREATE)

        self.assertEqual(self.open(self.dos('mixed.txt')), STATUS_SUCCESS)

    def test_a_path_cannot_leave_the_rootfs(self):
        # the host really has this file
        self.assertTrue(os.path.exists('/etc/hostname') or os.path.exists('/etc/passwd'))

        self.assertNotEqual(self.open('\\??\\C:\\..\\..\\..\\..\\..\\..\\etc\\passwd'), STATUS_SUCCESS)
        self.assertNotEqual(self.open(f'\\??\\{TEST_DIR}\\..\\..\\..\\..\\..\\..\\..\\etc\\passwd'), STATUS_SUCCESS)

    def test_other_namespaces_are_not_supported(self):
        self.assertEqual(self.open('\\Device\\HarddiskVolume1\\x'), STATUS_OBJECT_PATH_NOT_FOUND)

    def test_names_can_be_relative_to_a_directory_handle(self):
        open(self.host('inside.txt'), 'w').close()

        self.assertEqual(self.open(f'\\??\\{TEST_DIR}', options=FILE_DIRECTORY_FILE), STATUS_SUCCESS)
        directory = self.handle()

        self.assertEqual(self.open('inside.txt', root=directory), STATUS_SUCCESS)

    def test_directories_and_files_are_told_apart(self):
        open(self.host('plain.txt'), 'w').close()

        self.assertEqual(self.open(f'\\??\\{TEST_DIR}', options=FILE_NON_DIRECTORY_FILE), STATUS_FILE_IS_A_DIRECTORY)
        self.assertEqual(self.open(self.dos('plain.txt'), options=FILE_DIRECTORY_FILE), STATUS_NOT_A_DIRECTORY)

    def test_a_directory_can_be_created(self):
        self.assertEqual(self.create(self.dos('sub'), disposition=FILE_CREATE, options=FILE_DIRECTORY_FILE), STATUS_SUCCESS)

        self.assertTrue(os.path.isdir(self.host('sub')))

    def test_the_nsi_device_opens_as_a_device_and_other_names_are_not_devices(self):
        self.assertEqual(self.open('\\??\\Nsi'), STATUS_SUCCESS)
        self.assertIsInstance(self.manager.get(self.handle()).obj, NtDevice)
        self.assertEqual(self.manager.get(self.handle()).obj.name, 'nsi')

        self.assertNotEqual(self.open('\\??\\NoSuchDevice'), STATUS_SUCCESS)

    # attributes by name, and setting information

    def test_the_attributes_of_a_file_or_directory_are_found_by_name_without_opening_it(self):
        self.directory()

        for name, attributes, size in (('b.txt', 0x80, 5), ('sub', 0x10, 0)):
            attrs = self.object_attributes(self.dos(name))

            self.assertEqual(self.syscall(NTQUERYATTR, attrs, self.DATA), STATUS_SUCCESS)
            self.assertEqual(self.ql.mem.read_ptr(self.DATA + 32, 4), attributes)

            self.assertEqual(self.syscall(NTQUERYFULL, attrs, self.DATA), STATUS_SUCCESS)
            end_of_file, file_attributes = self.ql.mem.read_ptr(self.DATA + 40, 8), self.ql.mem.read_ptr(self.DATA + 48, 4)
            self.assertEqual((end_of_file, file_attributes), (size, attributes))

    def test_a_file_that_is_not_there_is_not_found_and_neither_is_the_path(self):
        self.directory()

        self.assertEqual(self.syscall(NTQUERYATTR, self.object_attributes(self.dos('nothing.txt')), self.DATA), STATUS_OBJECT_NAME_NOT_FOUND)
        self.assertEqual(self.syscall(NTQUERYATTR, self.object_attributes(self.dos('nodir\\nothing.txt')), self.DATA), STATUS_OBJECT_PATH_NOT_FOUND)

    def set_information(self, handle: int, info_class: int, data: bytes) -> int:
        self.ql.mem.write(self.DATA, data)

        return self.syscall(NTSETINFO, handle, self.IOSB, self.DATA, len(data), stack=(info_class,))

    def test_the_times_of_a_file_can_be_set_and_zero_leaves_them(self):
        self.create(self.dos('times.txt'))
        handle = self.handle()
        before = os.stat(self.host('times.txt')).st_mtime

        # FILE_BASIC_INFORMATION: creation, access, write, change, attributes; the write time is 2001-01-01
        written = (978307200 + 11644473600) * 10_000_000

        self.assertEqual(self.set_information(handle, 4, struct.pack('<QQQQI4x', 0, 0, written, 0, 0)), STATUS_SUCCESS)
        self.assertEqual(int(os.stat(self.host('times.txt')).st_mtime), 978307200)

        self.assertEqual(self.set_information(handle, 4, struct.pack('<QQQQI4x', 0, 0, 0, 0, 0)), STATUS_SUCCESS)
        self.assertEqual(int(os.stat(self.host('times.txt')).st_mtime), 978307200)
        self.assertNotEqual(before, 978307200)

    def test_the_position_and_the_end_of_a_file_can_be_set(self):
        self.create(self.dos('size.txt'))
        handle = self.handle()
        self.write(handle, b'0123456789')

        self.assertEqual(self.set_information(handle, 14, struct.pack('<Q', 2)), STATUS_SUCCESS)
        self.assertEqual(self.read(handle, 3), (STATUS_SUCCESS, b'234'))

        self.assertEqual(self.set_information(handle, 20, struct.pack('<Q', 4)), STATUS_SUCCESS)
        self.assertEqual(os.path.getsize(self.host('size.txt')), 4)

        # a file that is open for reading only cannot be cut
        self.assertEqual(self.open(self.dos('size.txt')), STATUS_SUCCESS)
        self.assertEqual(self.set_information(self.handle(), 20, struct.pack('<Q', 1)), STATUS_ACCESS_DENIED)

    def test_a_file_marked_for_deletion_goes_when_its_handle_is_closed(self):
        self.create(self.dos('doomed.txt'))
        handle = self.handle()

        self.assertEqual(self.set_information(handle, 13, b'\x01'), STATUS_SUCCESS)
        self.assertTrue(os.path.exists(self.host('doomed.txt')))

        self.assertEqual(self.syscall(NTCLOSE, handle), STATUS_SUCCESS)
        self.assertFalse(os.path.exists(self.host('doomed.txt')))

    def test_other_classes_and_short_buffers_are_refused(self):
        self.create(self.dos('x.txt'))

        self.assertEqual(self.set_information(self.handle(), 10, b'\x00' * 32), STATUS_NOT_IMPLEMENTED)
        self.assertEqual(self.set_information(self.handle(), 14, b'\x00' * 4), STATUS_INFO_LENGTH_MISMATCH)

        console = self.add_standard_stream()
        self.assertEqual(self.set_information(console, 14, struct.pack('<Q', 0)), STATUS_INVALID_DEVICE_REQUEST)

    def add_standard_stream(self) -> int:
        handle = Handle(obj=NtStandardStream(self.ql, 'stdout', False))
        self.manager.append(handle)

        return handle.id

    # directories

    def directory(self, files: tuple = ('b.txt', 'A.txt', 'sub')) -> int:
        for name in files:
            path = self.host(name)

            if name == 'sub':
                os.makedirs(path, exist_ok=True)
            else:
                with open(path, 'wb') as f:
                    f.write(b'x' * 5)

        self.assertEqual(self.open(self.dos(''), options=FILE_DIRECTORY_FILE), STATUS_SUCCESS)

        return self.handle()

    def list(self, handle: int, info_class: int = FILE_DIRECTORY_INFORMATION, length: int = 0x1000, single: int = 0, pattern: str = '', restart: int = 0) -> tuple:
        """(status, [(name, attributes, size)]) of one call"""

        name = 0

        if pattern:
            encoded = pattern.encode('utf-16le')
            self.ql.mem.write(self.NAME + 0x400, encoded)
            self.ql.mem.write(self.USTR + 0x40, struct.pack('<HHIQ', len(encoded), len(encoded), 0, self.NAME + 0x400))
            name = self.USTR + 0x40

        status = self.syscall(NTQUERYDIR, handle, 0, 0, 0, stack=(self.IOSB, self.DATA, length, info_class, single, name, restart))

        if status != STATUS_SUCCESS:
            return status, []

        entries, offset = [], 0

        while True:
            next_offset, _ = struct.unpack('<II', bytes(self.ql.mem.read(self.DATA + offset, 8)))

            if info_class == FILE_NAMES_INFORMATION:
                size, attributes, name_length, name_at = 0, 0, self.ql.mem.read_ptr(self.DATA + offset + 8, 4), offset + 12
            else:
                # end of file at 0x28, then the attributes and the length of the name
                size, attributes, name_length = (self.ql.mem.read_ptr(self.DATA + offset + 0x28, 8), self.ql.mem.read_ptr(self.DATA + offset + 0x38, 4),
                                                 self.ql.mem.read_ptr(self.DATA + offset + 0x3c, 4))
                name_at = offset + {FILE_DIRECTORY_INFORMATION: 0x40, FILE_BOTH_DIRECTORY_INFORMATION: 0x5e, FILE_ID_BOTH_DIRECTORY_INFORMATION: 0x68}[info_class]

            entries.append((bytes(self.ql.mem.read(self.DATA + name_at, name_length)).decode('utf-16le'), attributes, size))

            if not next_offset:
                break

            offset += next_offset

        return status, entries

    def test_a_directory_lists_dot_dotdot_and_its_files_with_their_sizes_and_attributes(self):
        handle = self.directory()

        status, entries = self.list(handle)

        self.assertEqual(status, STATUS_SUCCESS)
        self.assertEqual([name for name, _, _ in entries], ['.', '..', 'A.txt', 'b.txt', 'sub'])
        self.assertEqual([(name, attributes, size) for name, attributes, size in entries if name in ('A.txt', 'sub')], [('A.txt', 0x80, 5), ('sub', 0x10, 0)])

        # everything was returned: there is no more
        self.assertEqual(self.list(handle)[0], STATUS_NO_MORE_FILES)

    def test_the_records_of_every_class_have_the_names_where_the_class_puts_them(self):
        handle = self.directory()

        for info_class in (FILE_DIRECTORY_INFORMATION, FILE_BOTH_DIRECTORY_INFORMATION, FILE_ID_BOTH_DIRECTORY_INFORMATION, FILE_NAMES_INFORMATION):
            status, entries = self.list(handle, info_class, restart=1)

            self.assertEqual((status, [name for name, _, _ in entries]), (STATUS_SUCCESS, ['.', '..', 'A.txt', 'b.txt', 'sub']), info_class)

    def test_one_entry_at_a_time_and_as_many_as_fit(self):
        handle = self.directory()

        self.assertEqual([name for name, _, _ in self.list(handle, single=1)[1]], ['.'])
        self.assertEqual([name for name, _, _ in self.list(handle, single=1)[1]], ['..'])

        # 3 records of the smallest class fit in 3 * 0x50 bytes at most, and the rest comes in the next call
        status, entries = self.list(handle, length=0x40 + 2 * 0x40 + 0x10)

        self.assertEqual(status, STATUS_SUCCESS)
        self.assertLess(len(entries), 3)

        rest = [name for name, _, _ in entries]

        while True:
            status, entries = self.list(handle)

            if status != STATUS_SUCCESS:
                break

            rest += [name for name, _, _ in entries]

        self.assertEqual(rest, ['A.txt', 'b.txt', 'sub'])

    def test_the_pattern_of_the_first_call_filters_the_names_whatever_their_case(self):
        handle = self.directory()

        self.assertEqual([name for name, _, _ in self.list(handle, pattern='*.TXT')[1]], ['A.txt', 'b.txt'])

        # a pattern that matches nothing: no such file the first time
        other = self.directory()

        self.assertEqual(self.list(other, pattern='zzz*', restart=1)[0], STATUS_NO_SUCH_FILE)

    def test_a_restart_lists_the_directory_again(self):
        handle = self.directory()

        self.list(handle)

        self.assertEqual([name for name, _, _ in self.list(handle, restart=1)[1]][:2], ['.', '..'])

    def test_a_buffer_too_small_for_one_record_overflows(self):
        self.assertEqual(self.list(self.directory(), length=0x20)[0], STATUS_BUFFER_OVERFLOW)

    def test_only_directories_can_be_listed(self):
        self.create(self.dos('file.txt'))

        self.assertEqual(self.list(self.handle())[0], STATUS_INVALID_PARAMETER)
        self.assertEqual(self.list(self.directory(), info_class=0x7f)[0], STATUS_INVALID_INFO_CLASS)

    def test_the_ex_call_takes_its_options_as_flags(self):
        handle = self.directory()

        # restart and return a single entry
        status = self.syscall(NTQUERYDIREX, handle, 0, 0, 0, stack=(self.IOSB, self.DATA, 0x1000, FILE_DIRECTORY_INFORMATION, 0x3, 0))

        self.assertEqual(status, STATUS_SUCCESS)
        self.assertEqual(self.ql.mem.read_ptr(self.DATA, 4), 0)    # a single record: no next one
        self.assertEqual(self.ql.mem.read_ptr(self.DATA + 0x3c, 4), 2)    # the name is one character long: '.'

    # reading and writing

    def test_a_standard_stream_can_be_written_but_not_read_and_stays_open_when_closed(self):
        out = SimpleOutStream(1)
        self.ql.os.stdout = out

        handle = Handle(obj=NtStandardStream(self.ql, 'stdout', False))
        self.manager.append(handle)

        # the stream that is written is the current one, with no offset to apply
        self.assertEqual(self.write(handle.id, b'to the console'), STATUS_SUCCESS)
        self.assertEqual(self.io_status()[1], 14)
        self.assertEqual(out.read(), b'to the console')

        self.assertEqual(self.read(handle.id, 4)[0], STATUS_ACCESS_DENIED)

        self.assertEqual(self.syscall(NTCLOSE, handle.id), STATUS_SUCCESS)
        self.assertEqual(out.write(b'!'), 1)

    def test_what_is_written_can_be_read_back(self):
        self.create(self.dos('rw.txt'))
        handle = self.handle()

        self.assertEqual(self.write(handle, b'hello world'), STATUS_SUCCESS)
        self.assertEqual(self.io_status()[1], 11)

        self.assertEqual(self.read(handle, 5, offset=6), (STATUS_SUCCESS, b'world'))
        self.assertEqual(self.read(handle, 5, offset=0), (STATUS_SUCCESS, b'hello'))

    def test_writes_follow_the_file_pointer_when_no_offset_is_given(self):
        self.create(self.dos('seq.txt'))
        handle = self.handle()

        self.write(handle, b'one ')
        self.write(handle, b'two')

        self.assertEqual(self.read(handle, 7, offset=0), (STATUS_SUCCESS, b'one two'))

    def test_reading_at_the_end_reports_end_of_file(self):
        self.create(self.dos('empty.txt'))

        status, data = self.read(self.handle(), 10, offset=0)

        self.assertEqual((status, data, self.io_status()[1]), (STATUS_END_OF_FILE, b'', 0))

    def test_a_write_only_handle_cannot_be_read_and_a_read_only_one_cannot_be_written(self):
        self.create(self.dos('modes.txt'), access=GENERIC_WRITE)
        self.assertEqual(self.write(self.handle(), b'data'), STATUS_SUCCESS)
        self.assertEqual(self.read(self.handle(), 4, offset=0)[0], STATUS_ACCESS_DENIED)

        self.open(self.dos('modes.txt'), access=GENERIC_READ)
        self.assertEqual(self.write(self.handle(), b'more'), STATUS_ACCESS_DENIED)
        self.assertEqual(self.read(self.handle(), 4, offset=0), (STATUS_SUCCESS, b'data'))

    def test_only_files_can_be_read(self):
        plain = Handle(obj='not a file')
        self.manager.append(plain)

        self.assertEqual(self.read(plain.id, 1)[0], STATUS_OBJECT_TYPE_MISMATCH)
        self.assertEqual(self.write(plain.id, b'x'), STATUS_OBJECT_TYPE_MISMATCH)
        self.assertEqual(self.read(0x1234, 1)[0], STATUS_INVALID_HANDLE)

    def test_closing_the_handle_closes_the_host_file(self):
        self.create(self.dos('closing.txt'))
        handle = self.handle()
        file = self.manager.get(handle).obj

        self.assertEqual(self.syscall(NTCLOSE, handle), STATUS_SUCCESS)

        self.assertTrue(file.closed)

    # NtQueryInformationFile

    def query(self, handle: int, info_class: int, length: int = 0x40) -> int:
        return self.syscall(NTQUERYINFO, handle, self.IOSB, self.INFO, length, stack=(info_class,))

    def test_query_standard_information(self):
        with open(self.host('sized.bin'), 'wb') as f:
            f.write(b'x' * 123)

        self.open(self.dos('sized.bin'))

        self.assertEqual(self.query(self.handle(), FILE_STANDARD_INFORMATION), STATUS_SUCCESS)

        allocation, end_of_file, links, delete_pending, directory = struct.unpack('<QQIBB', bytes(self.ql.mem.read(self.INFO, 22)))

        self.assertEqual((end_of_file, directory), (123, 0))
        self.assertGreaterEqual(allocation, 123)
        self.assertEqual(self.io_status(), (STATUS_SUCCESS, 0x18))

    def test_query_basic_information_tells_directories_apart(self):
        self.open(f'\\??\\{TEST_DIR}', options=FILE_DIRECTORY_FILE)

        self.assertEqual(self.query(self.handle(), FILE_BASIC_INFORMATION), STATUS_SUCCESS)

        attributes = struct.unpack('<I', bytes(self.ql.mem.read(self.INFO + 0x20, 4)))[0]

        self.assertTrue(attributes & FILE_ATTRIBUTE_DIRECTORY)

    def test_query_position_information_follows_the_file_pointer(self):
        self.create(self.dos('pos.txt'))
        handle = self.handle()
        self.write(handle, b'12345')

        self.assertEqual(self.query(handle, FILE_POSITION_INFORMATION), STATUS_SUCCESS)

        self.assertEqual(self.ql.mem.read_ptr(self.INFO, 8), 5)

    def test_query_rejects_bad_classes_lengths_and_handles(self):
        self.create(self.dos('q.txt'))
        handle = self.handle()

        self.assertEqual(self.query(handle, 0x7f), STATUS_INVALID_INFO_CLASS)
        self.assertEqual(self.query(handle, FILE_STANDARD_INFORMATION, length=4), STATUS_INFO_LENGTH_MISMATCH)
        self.assertEqual(self.query(0x1234, FILE_STANDARD_INFORMATION), STATUS_INVALID_HANDLE)

    # NtFsControlFile

    def fs_control(self, handle: int, code: int, length: int = 64) -> int:
        # (file, event, apc routine, apc context, io status, code, input, input length, output, output length)
        return self.syscall(NTFSCONTROL, handle, 0, 0, 0, stack=(self.IOSB, code, 0, 0, self.INFO, length))

    def object_id(self, name: str) -> bytes:
        self.assertEqual(self.open(self.dos(name)), STATUS_SUCCESS)
        self.assertEqual(self.fs_control(self.handle(), FSCTL_GET_OBJECT_ID), STATUS_SUCCESS)
        self.assertEqual(self.io_status(), (STATUS_SUCCESS, 64))

        return bytes(self.ql.mem.read(self.INFO, 16))

    def test_object_ids_identify_files(self):
        open(self.host('one.dll'), 'w').close()
        open(self.host('two.dll'), 'w').close()

        first = self.object_id('one.dll')

        self.assertEqual(self.object_id('one.dll'), first)
        self.assertEqual(self.object_id('ONE.DLL'), first)
        self.assertNotEqual(self.object_id('two.dll'), first)

    def test_fs_control_rejects_bad_requests(self):
        open(self.host('ctl.dll'), 'w').close()
        self.open(self.dos('ctl.dll'))
        handle = self.handle()

        self.assertEqual(self.fs_control(handle, FSCTL_GET_OBJECT_ID, length=16), STATUS_BUFFER_TOO_SMALL)
        self.assertEqual(self.fs_control(handle, 0x900a8), STATUS_NOT_IMPLEMENTED)
        self.assertEqual(self.fs_control(0x1234, FSCTL_GET_OBJECT_ID), STATUS_INVALID_HANDLE)

        plain = Handle(obj='not a file')
        self.manager.append(plain)
        self.assertEqual(self.fs_control(plain.id, FSCTL_GET_OBJECT_ID), STATUS_OBJECT_TYPE_MISMATCH)


if __name__ == "__main__":
    unittest.main()
