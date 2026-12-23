#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import struct
import sys
import unittest

sys.path.append("..")

from unicorn.unicorn_const import UC_PROT_ALL, UC_PROT_EXEC, UC_PROT_NONE, UC_PROT_READ, UC_PROT_WRITE

from qiling import Qiling
from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
from qiling.os.windows.const import (
    MEM_COMMIT,
    MEM_DECOMMIT,
    MEM_FREE,
    MEM_PRIVATE,
    MEM_RELEASE,
    MEM_RESERVE,
    PAGE_EXECUTE_READ,
    PAGE_NOACCESS,
    PAGE_READONLY,
    PAGE_READWRITE,
    STATUS_CONFLICTING_ADDRESSES,
    STATUS_FREE_VM_NOT_AT_BASE,
    STATUS_DLL_NOT_FOUND,
    STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER,
    STATUS_MEMORY_NOT_ALLOCATED,
    STATUS_NOT_COMMITTED,
    STATUS_SUCCESS,
    STATUS_UNABLE_TO_FREE_VM
)
from qiling.loader.loader import Image
from qiling.os.windows.ntmemory import register
from qiling.os.windows.ntsyscall import NtSyscallDispatcher, NtSyscallTable, PythonBackend

NTALLOCATE = 0x18
NTFREE     = 0x1e
NTPROTECT  = 0x50
NTQUERY    = 0x23

TABLE = {
    NTALLOCATE : 'NtAllocateVirtualMemory',
    NTFREE     : 'NtFreeVirtualMemory',
    NTPROTECT  : 'NtProtectVirtualMemory',
    NTQUERY    : 'NtQueryVirtualMemory'
}

CURRENT_PROCESS = 0xffffffffffffffff

PAGE = 0x1000
GRANULARITY = 0x10000


class NtMemoryTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"

    # scratch memory inside the shellcode mapping, for syscall arguments and the stack
    SCRATCH = 0x140000800
    STACK = 0x140000400

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling(code=b'\x90' * 8, rootfs=cls.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)

    def setUp(self) -> None:
        backend = PythonBackend()
        register(backend)
        self.dispatcher = NtSyscallDispatcher(NtSyscallTable(TABLE), backend)

        self.addCleanup(self.release_everything)

    def release_everything(self) -> None:
        memory = getattr(self.ql.os, 'nt_memory', None)

        if memory is not None:
            memory.release_all()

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

    # helpers around the in/out parameters

    def allocate(self, base: int, size: int, kind: int, protect: int = PAGE_READWRITE, process: int = CURRENT_PROCESS):
        """Returns (status, base, size)"""

        self.ql.mem.write_ptr(self.SCRATCH, base, 8)
        self.ql.mem.write_ptr(self.SCRATCH + 8, size, 8)

        status = self.syscall(NTALLOCATE, process, self.SCRATCH, 0, self.SCRATCH + 8, stack=(kind, protect))

        return status, self.ql.mem.read_ptr(self.SCRATCH, 8), self.ql.mem.read_ptr(self.SCRATCH + 8, 8)

    def free(self, base: int, size: int, kind: int) -> int:
        self.ql.mem.write_ptr(self.SCRATCH, base, 8)
        self.ql.mem.write_ptr(self.SCRATCH + 8, size, 8)

        return self.syscall(NTFREE, CURRENT_PROCESS, self.SCRATCH, self.SCRATCH + 8, kind)

    def protect(self, base: int, size: int, protect: int):
        """Returns (status, old protection)"""

        self.ql.mem.write_ptr(self.SCRATCH, base, 8)
        self.ql.mem.write_ptr(self.SCRATCH + 8, size, 8)

        status = self.syscall(NTPROTECT, CURRENT_PROCESS, self.SCRATCH, self.SCRATCH + 8, protect, stack=(self.SCRATCH + 0x10,))

        return status, self.ql.mem.read_ptr(self.SCRATCH + 0x10, 4)

    def query(self, address: int, info_class: int = 0, length: int = 0x30):
        """Returns a dict of MEMORY_BASIC_INFORMATION fields, or the failing status"""

        status = self.syscall(NTQUERY, CURRENT_PROCESS, address, info_class, self.SCRATCH + 0x100, stack=(length, self.SCRATCH + 0x1f0))

        if status != STATUS_SUCCESS:
            return status

        base, alloc_base, alloc_protect, size, state, protect, kind = struct.unpack('<QQI4xQIII', bytes(self.ql.mem.read(self.SCRATCH + 0x100, 0x30))[:0x30 - 4])

        return dict(base=base, alloc_base=alloc_base, alloc_protect=alloc_protect, size=size, state=state, protect=protect, type=kind)

    def uc_perms(self, address: int) -> int:
        return next(perms for start, end, perms, *_ in self.ql.mem.map_info if start <= address < end)

    # NtAllocateVirtualMemory

    def test_nothing_is_mapped_in_the_first_64k_so_that_null_is_never_a_pointer(self):
        for _ in range(3):
            status, base, _ = self.allocate(0, 0x10000, MEM_RESERVE, PAGE_NOACCESS)

            self.assertEqual(status, STATUS_SUCCESS)
            self.assertGreaterEqual(base, 0x10000)

    def test_a_dll_gets_one_handle_for_its_unix_half_and_ntdll_keeps_the_first(self):
        # two images that the loader lists, by the base that the DLL is asked about
        ntdll, other = Image(0x170000000, 0x170100000, 'ntdll.dll'), Image(0x178000000, 0x178100000, 'ws2_32.dll')
        self.ql.loader.images.extend((ntdll, other))
        self.addCleanup(lambda: [self.ql.loader.images.remove(image) for image in (ntdll, other)])

        def unix_handle(address: int, length: int = 8) -> tuple:
            status = self.syscall(NTQUERY, CURRENT_PROCESS, address, 1000, self.SCRATCH + 0x100, stack=(length, 0))

            return status, self.ql.mem.read_ptr(self.SCRATCH + 0x100, 8)

        handles = [unix_handle(image.base) for image in (other, ntdll, other)]

        self.assertEqual([status for status, _ in handles], [STATUS_SUCCESS] * 3)

        # the same DLL has the same handle, another DLL another one, and none is 1, which is the one that ntdll's unix half has
        self.assertEqual(handles[0][1], handles[2][1])
        self.assertNotEqual(handles[0][1], handles[1][1])
        self.assertNotIn(1, [handle for _, handle in handles])

        self.assertEqual(unix_handle(0x1234000)[0], STATUS_DLL_NOT_FOUND)
        self.assertEqual(unix_handle(other.base, 4)[0], STATUS_INFO_LENGTH_MISMATCH)

    def test_reserve_then_commit(self):
        status, base, size = self.allocate(0, 0x10000, MEM_RESERVE, PAGE_NOACCESS)

        self.assertEqual(status, STATUS_SUCCESS)
        self.assertEqual(base % GRANULARITY, 0)
        self.assertEqual(size, 0x10000)

        info = self.query(base)
        # reserved pages have no protection of their own; what was asked for is the allocation protection
        self.assertEqual((info['state'], info['protect'], info['alloc_protect'], info['size']), (MEM_RESERVE, 0, PAGE_NOACCESS, 0x10000))
        self.assertEqual(self.uc_perms(base), UC_PROT_NONE)

        self.assertEqual(self.allocate(base, 0x2000, MEM_COMMIT, PAGE_READWRITE), (STATUS_SUCCESS, base, 0x2000))

        info = self.query(base)
        self.assertEqual((info['state'], info['protect'], info['size']), (MEM_COMMIT, PAGE_READWRITE, 0x2000))
        self.assertEqual(self.uc_perms(base), UC_PROT_READ | UC_PROT_WRITE)

        # the rest is still reserved
        self.assertEqual(self.query(base + 0x2000)['state'], MEM_RESERVE)

    def test_commit_without_a_base_reserves_and_commits(self):
        status, base, size = self.allocate(0, 0x1800, MEM_COMMIT, PAGE_READWRITE)

        self.assertEqual(status, STATUS_SUCCESS)
        self.assertEqual(size, 0x2000)      # rounded up to pages

        info = self.query(base)
        self.assertEqual((info['state'], info['alloc_base'], info['type']), (MEM_COMMIT, base, MEM_PRIVATE))

    def test_explicit_base_is_honoured(self):
        wanted = self.ql.mem.find_free_space(0x10000, minaddr=0x30000000, align=GRANULARITY)

        self.assertEqual(self.allocate(wanted, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY), (STATUS_SUCCESS, wanted, 0x1000))
        self.assertEqual(self.uc_perms(wanted), UC_PROT_READ)

    def test_reserving_taken_memory_conflicts(self):
        _, base, _ = self.allocate(0, 0x10000, MEM_RESERVE | MEM_COMMIT)

        status, _, _ = self.allocate(base, 0x1000, MEM_RESERVE)

        self.assertEqual(status, STATUS_CONFLICTING_ADDRESSES)

    def test_committed_memory_is_zero_and_usable(self):
        _, base, _ = self.allocate(0, 0x2000, MEM_RESERVE | MEM_COMMIT)

        self.assertEqual(bytes(self.ql.mem.read(base, 0x2000)), b'\x00' * 0x2000)

        self.ql.mem.write(base, b'data')
        self.assertEqual(bytes(self.ql.mem.read(base, 4)), b'data')

    def test_allocate_rejects_bad_requests(self):
        self.assertEqual(self.allocate(0, 0x1000, 0)[0], STATUS_INVALID_PARAMETER)                      # neither commit nor reserve
        self.assertEqual(self.allocate(0, 0, MEM_COMMIT)[0], STATUS_INVALID_PARAMETER)                  # empty
        self.assertEqual(self.allocate(0, 0x1000, MEM_COMMIT, process=0x4321)[0], STATUS_INVALID_HANDLE)  # another process

    # NtFreeVirtualMemory

    def test_release_frees_the_whole_allocation(self):
        _, base, _ = self.allocate(0, 0x4000, MEM_RESERVE | MEM_COMMIT)

        self.assertEqual(self.free(base, 0, MEM_RELEASE), STATUS_SUCCESS)

        self.assertEqual(self.query(base)['state'], MEM_FREE)
        self.assertTrue(self.ql.mem.is_available(base, 0x4000))

    def test_release_must_be_whole_and_at_the_base(self):
        _, base, _ = self.allocate(0, 0x4000, MEM_RESERVE | MEM_COMMIT)

        self.assertEqual(self.free(base, 0x1000, MEM_RELEASE), STATUS_INVALID_PARAMETER)
        self.assertEqual(self.free(base + 0x1000, 0, MEM_RELEASE), STATUS_FREE_VM_NOT_AT_BASE)

    def test_decommit_returns_pages_to_reserved_and_clears_them(self):
        _, base, _ = self.allocate(0, 0x4000, MEM_RESERVE | MEM_COMMIT)
        self.ql.mem.write(base + 0x1000, b'secret')

        self.assertEqual(self.free(base + 0x1000, 0x1000, MEM_DECOMMIT), STATUS_SUCCESS)

        self.assertEqual(self.query(base + 0x1000)['state'], MEM_RESERVE)
        self.assertEqual(self.query(base)['state'], MEM_COMMIT)

        self.allocate(base + 0x1000, 0x1000, MEM_COMMIT)
        self.assertEqual(bytes(self.ql.mem.read(base + 0x1000, 6)), b'\x00' * 6)

    def test_freeing_what_was_not_allocated_is_rejected(self):
        free = self.ql.mem.find_free_space(0x10000, minaddr=0x50000000, align=GRANULARITY)

        self.assertEqual(self.free(free, 0, MEM_RELEASE), STATUS_MEMORY_NOT_ALLOCATED)

    def test_memory_that_the_syscalls_did_not_allocate_cannot_be_freed(self):
        foreign = self.ql.mem.find_free_space(0x1000, minaddr=0x60000000, align=GRANULARITY)
        self.ql.mem.map(foreign, 0x1000)
        self.addCleanup(self.ql.mem.unmap, foreign, 0x1000)

        self.assertEqual(self.free(foreign, 0, MEM_RELEASE), STATUS_UNABLE_TO_FREE_VM)

    # NtProtectVirtualMemory

    def test_protect_changes_the_protection_and_returns_the_old_one(self):
        _, base, _ = self.allocate(0, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)

        self.assertEqual(self.protect(base, 0x1000, PAGE_EXECUTE_READ), (STATUS_SUCCESS, PAGE_READWRITE))

        self.assertEqual(self.query(base)['protect'], PAGE_EXECUTE_READ)
        self.assertEqual(self.uc_perms(base), UC_PROT_READ | UC_PROT_EXEC)
        self.assertEqual(self.query(base + 0x1000)['protect'], PAGE_READWRITE)

    def test_protect_needs_committed_memory(self):
        _, base, _ = self.allocate(0, 0x2000, MEM_RESERVE)

        self.assertEqual(self.protect(base, 0x1000, PAGE_READWRITE)[0], STATUS_NOT_COMMITTED)

    def test_protect_works_on_memory_mapped_by_others(self):
        foreign = self.ql.mem.find_free_space(0x1000, minaddr=0x60000000, align=GRANULARITY)
        self.ql.mem.map(foreign, 0x1000, UC_PROT_ALL)
        self.addCleanup(self.ql.mem.unmap, foreign, 0x1000)

        self.assertEqual(self.protect(foreign, 0x1000, PAGE_READONLY)[0], STATUS_SUCCESS)
        self.assertEqual(self.uc_perms(foreign), UC_PROT_READ)

    # NtQueryVirtualMemory

    def test_query_splits_an_allocation_into_regions(self):
        _, base, _ = self.allocate(0, 0x4000, MEM_RESERVE, PAGE_READONLY)
        self.allocate(base + 0x1000, 0x1000, MEM_COMMIT, PAGE_READWRITE)

        regions = [(self.query(base + offset)['state'], self.query(base + offset)['size']) for offset in (0, 0x1000, 0x2000)]

        self.assertEqual(regions, [(MEM_RESERVE, 0x1000), (MEM_COMMIT, 0x1000), (MEM_RESERVE, 0x2000)])

        info = self.query(base + 0x1234)
        self.assertEqual((info['base'], info['alloc_base'], info['alloc_protect']), (base + 0x1000, base, PAGE_READONLY))

    def test_query_of_free_memory(self):
        free = self.ql.mem.find_free_space(0x10000, minaddr=0x50000000, align=GRANULARITY)

        info = self.query(free)

        self.assertEqual((info['state'], info['alloc_base'], info['protect']), (MEM_FREE, 0, PAGE_NOACCESS))
        self.assertGreaterEqual(info['size'], 0x10000)

    def test_query_of_memory_mapped_by_others(self):
        foreign = self.ql.mem.find_free_space(0x2000, minaddr=0x60000000, align=GRANULARITY)
        self.ql.mem.map(foreign, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        self.addCleanup(self.ql.mem.unmap, foreign, 0x2000)

        info = self.query(foreign + 0x10)

        self.assertEqual((info['base'], info['size'], info['state'], info['protect']), (foreign, 0x2000, MEM_COMMIT, PAGE_READWRITE))

    def test_query_rejects_unknown_classes_and_small_buffers(self):
        self.assertEqual(self.query(0x1000, info_class=0x7f), STATUS_INVALID_INFO_CLASS)
        self.assertEqual(self.query(0x1000, length=0x10), STATUS_INFO_LENGTH_MISMATCH)


if __name__ == "__main__":
    unittest.main()
