#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import os
import struct
import sys
import tempfile
import unittest

sys.path.append("..")

import pefile
from unicorn.unicorn_const import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE

from qiling import Qiling
from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
from qiling.os.windows.const import (
    MEM_COMMIT,
    MEM_IMAGE,
    MEM_MAPPED,
    MEM_RELEASE,
    PAGE_READONLY,
    PAGE_READWRITE,
    STATUS_CONFLICTING_ADDRESSES,
    STATUS_INVALID_HANDLE,
    STATUS_IMAGE_NOT_AT_BASE,
    STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_IMAGE_FORMAT,
    STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER,
    STATUS_NOT_MAPPED_VIEW,
    STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_SUCCESS,
    STATUS_UNABLE_TO_FREE_VM
)
from qiling.os.windows.handle import Handle, HandleManager
from qiling.os.windows.ntfile import NtFile
from qiling.os.windows.ntmemory import memory_of
from qiling.os.windows import ntmemory, ntsection
from qiling.os.windows.ntsection import SEC_COMMIT, SEC_IMAGE, SECTION_BASIC_INFORMATION, SECTION_IMAGE_INFORMATION
from qiling.os.windows.ntsyscall import NtSyscallDispatcher, NtSyscallTable, PythonBackend

NTCREATESECTION = 0x4a
NTMAPVIEW       = 0x28
NTUNMAPVIEW     = 0x2a
NTFREE          = 0x1e
NTQUERY         = 0x23
NTQUERYSECTION  = 0x51

TABLE = {
    NTCREATESECTION : 'NtCreateSection',
    NTMAPVIEW       : 'NtMapViewOfSection',
    NTUNMAPVIEW     : 'NtUnmapViewOfSection',
    NTFREE          : 'NtFreeVirtualMemory',
    NTQUERY         : 'NtQueryVirtualMemory',
    NTQUERYSECTION  : 'NtQuerySection'
}

CURRENT_PROCESS = 0xffffffffffffffff
STATUS_IMAGE_NOT_AT_BASE_VALUE = STATUS_IMAGE_NOT_AT_BASE

PAGE = 0x1000


class NtSectionTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"
    # an image that can be moved, and one that cannot: it has no relocations
    IMAGE = os.path.join(ROOTFS, 'Windows', 'System32', 'advapi32.dll')
    FIXED_IMAGE = os.path.join(ROOTFS, 'bin', 'x8664_hello.exe')

    STACK = 0x140000400
    SCRATCH = 0x140001000

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling(code=b'\x90' * 8, rootfs=cls.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)

    def setUp(self) -> None:
        self.ql.os.handle_manager = HandleManager()
        self.manager = self.ql.os.handle_manager

        backend = PythonBackend()
        ntsection.register(backend)
        ntmemory.register(backend)
        self.dispatcher = NtSyscallDispatcher(NtSyscallTable(TABLE), backend)

        images = list(self.ql.loader.images)
        self.addCleanup(lambda: self.ql.loader.images.__setitem__(slice(None), images))
        self.addCleanup(lambda: memory_of(self.ql).release_all())

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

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

    def file_handle(self, path: str) -> int:
        handle = Handle(obj=NtFile(path, path, True, False, False, open(path, 'rb')))
        self.manager.append(handle)
        self.addCleanup(handle.obj.close)

        return handle.id

    def data_file(self, content: bytes) -> str:
        path = os.path.join(self.tmp.name, 'data.bin')

        with open(path, 'wb') as f:
            f.write(content)

        return path

    def create_section(self, attributes: int, protect: int = PAGE_READONLY, file: int = 0, size=None) -> tuple[int, int]:
        """Returns (status, section handle)"""

        out = self.SCRATCH
        self.ql.mem.write_ptr(out, 0, 8)

        size_ptr = 0
        if size is not None:
            size_ptr = self.SCRATCH + 0x10
            self.ql.mem.write_ptr(size_ptr, size, 8)

        status = self.syscall(NTCREATESECTION, out, 0xf001f, 0, size_ptr, stack=(protect, attributes, file))

        return status, self.ql.mem.read_ptr(out, 8)

    def map(self, section: int, base: int = 0, size: int = 0, offset: int = 0, protect: int = PAGE_READONLY, process: int = CURRENT_PROCESS):
        """Returns (status, base, size)"""

        base_ptr, size_ptr, offset_ptr = self.SCRATCH + 0x20, self.SCRATCH + 0x28, self.SCRATCH + 0x30

        self.ql.mem.write_ptr(base_ptr, base, 8)
        self.ql.mem.write_ptr(size_ptr, size, 8)
        self.ql.mem.write_ptr(offset_ptr, offset, 8)

        status = self.syscall(NTMAPVIEW, section, process, base_ptr, 0, stack=(0, offset_ptr, size_ptr, 2, 0, protect))

        return status, self.ql.mem.read_ptr(base_ptr, 8), self.ql.mem.read_ptr(size_ptr, 8)

    def unmap(self, base: int) -> int:
        return self.syscall(NTUNMAPVIEW, CURRENT_PROCESS, base)

    def uc_perms(self, address: int) -> int:
        return next(perms for start, end, perms, *_ in self.ql.mem.map_info if start <= address < end)

    def region_type(self, address: int) -> int:
        out = self.SCRATCH + 0x100

        self.syscall(NTQUERY, CURRENT_PROCESS, address, 0, out, stack=(0x30, 0))

        return struct.unpack('<I', bytes(self.ql.mem.read(out + 0x28, 4)))[0]

    # image sections

    def test_an_image_is_mapped_with_its_headers_and_section_protections(self):
        pe = pefile.PE(self.IMAGE, fast_load=True)
        size = self.ql.mem.align_up(pe.OPTIONAL_HEADER.SizeOfImage, PAGE)
        at_preferred_base = self.ql.mem.is_available(pe.OPTIONAL_HEADER.ImageBase, size)

        status, section = self.create_section(SEC_IMAGE, file=self.file_handle(self.IMAGE))
        self.assertEqual(status, STATUS_SUCCESS)

        status, base, view_size = self.map(section)

        # the preferred base is used when it is free, otherwise the image is relocated
        self.assertEqual(status, STATUS_SUCCESS if at_preferred_base else STATUS_IMAGE_NOT_AT_BASE_VALUE)
        self.assertEqual(base == pe.OPTIONAL_HEADER.ImageBase, at_preferred_base)
        self.assertEqual(view_size, size)

        self.assertEqual(bytes(self.ql.mem.read(base, 2)), b'MZ')
        self.assertEqual(self.region_type(base), MEM_IMAGE)
        self.assertEqual(self.uc_perms(base), UC_PROT_READ)

        text = next(s for s in pe.sections if s.Name.startswith(b'.text'))
        self.assertEqual(self.uc_perms(base + text.VirtualAddress), UC_PROT_READ | UC_PROT_EXEC)

        data = next(s for s in pe.sections if s.Name.startswith(b'.data'))
        self.assertEqual(self.uc_perms(base + data.VirtualAddress), UC_PROT_READ | UC_PROT_WRITE)

    def test_an_image_that_is_moved_is_left_for_the_caller_to_relocate(self):
        pe = pefile.PE(self.IMAGE, fast_load=True)
        pe.parse_data_directories()

        entry = next(e for block in pe.DIRECTORY_ENTRY_BASERELOC for e in block.entries if e.type == pefile.RELOCATION_TYPE['IMAGE_REL_BASED_DIR64'])
        original = struct.unpack('<Q', pe.get_memory_mapped_image()[entry.rva:entry.rva + 8])[0]

        wanted = self.ql.mem.find_free_space(pe.OPTIONAL_HEADER.SizeOfImage, minaddr=0x300000000, align=0x10000)
        self.assertNotEqual(wanted, pe.OPTIONAL_HEADER.ImageBase)

        _, section = self.create_section(SEC_IMAGE, file=self.file_handle(self.IMAGE))
        status, base, _ = self.map(section, base=wanted)

        self.assertEqual((status, base), (STATUS_IMAGE_NOT_AT_BASE_VALUE, wanted))
        # the pointers are those of the file: Wine's loader applies the relocations on STATUS_IMAGE_NOT_AT_BASE, and doing it here
        # as well moved them twice
        self.assertEqual(self.ql.mem.read_ptr(base + entry.rva, 8), original)

    def test_an_image_without_relocations_cannot_be_moved(self):
        pe = pefile.PE(self.FIXED_IMAGE, fast_load=True)
        self.assertTrue(pe.FILE_HEADER.Characteristics & 1, 'the fixture is expected to have its relocations stripped')

        wanted = self.ql.mem.find_free_space(pe.OPTIONAL_HEADER.SizeOfImage, minaddr=0x300000000, align=0x10000)

        _, section = self.create_section(SEC_IMAGE, file=self.file_handle(self.FIXED_IMAGE))

        self.assertEqual(self.map(section, base=wanted)[0], STATUS_CONFLICTING_ADDRESSES)
        self.assertTrue(self.ql.mem.is_available(wanted, pe.OPTIONAL_HEADER.SizeOfImage))

    def test_an_image_is_registered_with_the_loader_and_unregistered_when_unmapped(self):
        _, section = self.create_section(SEC_IMAGE, file=self.file_handle(self.IMAGE))
        _, base, size = self.map(section)

        self.assertTrue(any(image.base == base for image in self.ql.loader.images))

        self.assertEqual(self.unmap(base), STATUS_SUCCESS)

        self.assertFalse(any(image.base == base for image in self.ql.loader.images))
        self.assertTrue(self.ql.mem.is_available(base, size))

    def test_something_that_is_not_an_image_is_rejected(self):
        path = self.data_file(b'not a pe file' * 100)

        self.assertEqual(self.create_section(SEC_IMAGE, file=self.file_handle(path))[0], STATUS_INVALID_IMAGE_FORMAT)

    def test_an_image_section_needs_a_file(self):
        self.assertEqual(self.create_section(SEC_IMAGE)[0], STATUS_INVALID_HANDLE)

        plain = Handle(obj='not a file')
        self.manager.append(plain)

        self.assertEqual(self.create_section(SEC_IMAGE, file=plain.id)[0], STATUS_OBJECT_TYPE_MISMATCH)

    def test_mapping_over_taken_memory_conflicts(self):
        _, section = self.create_section(SEC_IMAGE, file=self.file_handle(self.IMAGE))

        self.assertEqual(self.map(section, base=self.SCRATCH)[0], STATUS_CONFLICTING_ADDRESSES)

    # data sections

    def test_a_file_section_shows_the_file_and_zeroes_after_it(self):
        path = self.data_file(b'file content')

        _, section = self.create_section(SEC_COMMIT, file=self.file_handle(path))
        status, base, size = self.map(section)

        self.assertEqual(status, STATUS_SUCCESS)
        self.assertEqual(size, PAGE)
        self.assertEqual(bytes(self.ql.mem.read(base, 12)), b'file content')
        self.assertEqual(bytes(self.ql.mem.read(base + 12, 4)), b'\x00' * 4)
        self.assertEqual(self.region_type(base), MEM_MAPPED)
        self.assertEqual(self.uc_perms(base), UC_PROT_READ)

    def test_a_view_can_start_at_an_offset_into_the_file(self):
        path = self.data_file(b'a' * 0x10000 + b'second view')

        _, section = self.create_section(SEC_COMMIT, file=self.file_handle(path))
        _, base, _ = self.map(section, offset=0x10000)

        self.assertEqual(bytes(self.ql.mem.read(base, 11)), b'second view')

    def test_changes_to_a_view_do_not_reach_the_file(self):
        path = self.data_file(b'original')

        _, section = self.create_section(SEC_COMMIT, PAGE_READWRITE, file=self.file_handle(path))
        _, base, _ = self.map(section, protect=PAGE_READWRITE)

        self.ql.mem.write(base, b'changed!')

        with open(path, 'rb') as f:
            self.assertEqual(f.read(), b'original')

    def test_a_section_without_a_file_is_zero_filled_memory(self):
        _, section = self.create_section(SEC_COMMIT, PAGE_READWRITE, size=0x3000)

        status, base, size = self.map(section, protect=PAGE_READWRITE)

        self.assertEqual((status, size), (STATUS_SUCCESS, 0x3000))
        self.assertEqual(bytes(self.ql.mem.read(base, 0x3000)), b'\x00' * 0x3000)
        self.assertEqual(self.uc_perms(base), UC_PROT_READ | UC_PROT_WRITE)

    def test_a_data_section_of_a_file_with_no_size_or_a_size_of_zero_is_as_big_as_the_file(self):
        size = os.path.getsize(self.IMAGE)

        for given in (None, 0):
            status, section = self.create_section(SEC_COMMIT, PAGE_READONLY, file=self.file_handle(self.IMAGE), size=given)

            self.assertEqual(status, STATUS_SUCCESS, given)
            self.assertEqual(self.map(section)[2], self.ql.mem.align_up(size), given)

    def test_a_section_without_a_file_needs_a_size(self):
        self.assertEqual(self.create_section(SEC_COMMIT, PAGE_READWRITE)[0], STATUS_INVALID_PARAMETER)

    # views

    def test_unmapping_releases_the_view(self):
        _, section = self.create_section(SEC_COMMIT, PAGE_READWRITE, size=0x2000)
        _, base, size = self.map(section, protect=PAGE_READWRITE)

        self.assertEqual(self.unmap(base), STATUS_SUCCESS)
        self.assertTrue(self.ql.mem.is_available(base, size))

        self.assertEqual(self.unmap(base), STATUS_NOT_MAPPED_VIEW)

    def test_a_view_is_not_freed_as_virtual_memory(self):
        _, section = self.create_section(SEC_COMMIT, PAGE_READWRITE, size=0x2000)
        _, base, _ = self.map(section, protect=PAGE_READWRITE)

        self.ql.mem.write_ptr(self.SCRATCH + 0x40, base, 8)
        self.ql.mem.write_ptr(self.SCRATCH + 0x48, 0, 8)

        self.assertEqual(self.syscall(NTFREE, CURRENT_PROCESS, self.SCRATCH + 0x40, self.SCRATCH + 0x48, MEM_RELEASE), STATUS_UNABLE_TO_FREE_VM)

    def test_mapping_needs_a_section_and_the_current_process(self):
        _, section = self.create_section(SEC_COMMIT, PAGE_READWRITE, size=0x1000)
        plain = Handle(obj='not a section')
        self.manager.append(plain)

        self.assertEqual(self.map(plain.id)[0], STATUS_OBJECT_TYPE_MISMATCH)
        self.assertEqual(self.map(0x1234)[0], STATUS_INVALID_HANDLE)
        self.assertEqual(self.map(section, process=0x4321)[0], STATUS_INVALID_HANDLE)


    # NtQuerySection

    def query_section(self, section: int, info_class: int, length: int = 0x40) -> int:
        return self.syscall(NTQUERYSECTION, section, info_class, self.SCRATCH + 0x200, length, stack=(self.SCRATCH + 0x1f0,))

    def test_the_image_information_of_a_section_is_that_of_its_file(self):
        pe = pefile.PE(self.IMAGE, fast_load=True)
        _, section = self.create_section(SEC_IMAGE, file=self.file_handle(self.IMAGE))

        self.assertEqual(self.query_section(section, SECTION_IMAGE_INFORMATION), STATUS_SUCCESS)

        transfer, _, _, _, subsystem, _, _, _, _, _, _, machine = struct.unpack('<QI4xQQIHHHHHHH', bytes(self.ql.mem.read(self.SCRATCH + 0x200, 0x32)))

        # the image is not mapped, so the entry point is that of its preferred base
        self.assertEqual(transfer, pe.OPTIONAL_HEADER.ImageBase + pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        self.assertEqual((subsystem, machine), (pe.OPTIONAL_HEADER.Subsystem, pe.FILE_HEADER.Machine))
        self.assertEqual(self.ql.mem.read_ptr(self.SCRATCH + 0x1f0, 4), 0x40)

    def test_the_basic_information_of_a_section(self):
        path = self.data_file(b'x' * 0x1800)
        _, section = self.create_section(SEC_COMMIT, file=self.file_handle(path))

        self.assertEqual(self.query_section(section, SECTION_BASIC_INFORMATION), STATUS_SUCCESS)

        base, attributes, size = struct.unpack('<QI4xQ', bytes(self.ql.mem.read(self.SCRATCH + 0x200, 0x18)))

        self.assertEqual((base, attributes, size), (0, SEC_COMMIT, 0x1800))

        _, image = self.create_section(SEC_IMAGE, file=self.file_handle(self.IMAGE))
        self.query_section(image, SECTION_BASIC_INFORMATION)

        self.assertEqual(self.ql.mem.read_ptr(self.SCRATCH + 0x208, 4), SEC_IMAGE)

    def test_section_queries_reject_bad_requests(self):
        _, section = self.create_section(SEC_IMAGE, file=self.file_handle(self.IMAGE))
        plain = Handle(obj='not a section')
        self.manager.append(plain)

        self.assertEqual(self.query_section(section, 0x7f), STATUS_INVALID_INFO_CLASS)
        self.assertEqual(self.query_section(section, SECTION_IMAGE_INFORMATION, length=0x10), STATUS_INFO_LENGTH_MISMATCH)
        self.assertEqual(self.query_section(0x1234, SECTION_BASIC_INFORMATION), STATUS_INVALID_HANDLE)
        self.assertEqual(self.query_section(plain.id, SECTION_BASIC_INFORMATION), STATUS_OBJECT_TYPE_MISMATCH)

        # only an image section has image information
        data = self.data_file(b'x')
        _, other = self.create_section(SEC_COMMIT, file=self.file_handle(data))
        self.assertEqual(self.query_section(other, SECTION_IMAGE_INFORMATION), STATUS_INVALID_PARAMETER)


if __name__ == "__main__":
    unittest.main()
