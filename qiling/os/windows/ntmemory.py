#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""NT virtual memory: NtAllocateVirtualMemory, NtFreeVirtualMemory, NtProtectVirtualMemory and
NtQueryVirtualMemory.

Memory is reserved and committed as Windows does: a reservation takes address space and is mapped
with no access, committing makes pages usable with the requested protection, decommitting clears
them and takes the access away again. Whatever the syscalls did not allocate (images, stacks, the
heap...) can be queried and have its protection changed, but not freed.
"""

import bisect
import struct

from typing import Optional

from unicorn.unicorn_const import UC_PROT_EXEC, UC_PROT_NONE, UC_PROT_READ, UC_PROT_WRITE

from qiling import Qiling
from qiling.exception import QlOutOfMemory
from qiling.os.windows.const import (
    MEM_COMMIT,
    MEM_DECOMMIT,
    MEM_FREE,
    MEM_IMAGE,
    MEM_PRIVATE,
    MEM_RELEASE,
    MEM_RESERVE,
    PAGE_EXECUTE,
    PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY,
    PAGE_NOACCESS,
    PAGE_READONLY,
    PAGE_READWRITE,
    PAGE_WRITECOPY,
    STATUS_CONFLICTING_ADDRESSES,
    STATUS_DLL_NOT_FOUND,
    STATUS_FREE_VM_NOT_AT_BASE,
    STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PAGE_PROTECTION,
    STATUS_INVALID_PARAMETER,
    STATUS_MEMORY_NOT_ALLOCATED,
    STATUS_NO_MEMORY,
    STATUS_NOT_COMMITTED,
    STATUS_NOT_MAPPED_VIEW,
    STATUS_SUCCESS,
    STATUS_UNABLE_TO_FREE_VM
)
from qiling.os.windows.nthandles import is_current_process
from qiling.os.windows.ntsyscall import NtSyscallArgs, PythonBackend

PAGE_SIZE = 0x1000

# the class of NtQueryVirtualMemory that is Wine's own: the handle to call the unix half of a DLL
MEMORY_WINE_UNIX_FUNCS = 1000
ALLOCATION_GRANULARITY = 0x10000

# the lowest address that a program may be given: the first 64 KB are never mapped, so that a null pointer is one
LOWEST_USER_ADDRESS = 0x10000

MEMORY_BASIC_INFORMATION_CLASS = 0
MEMORY_BASIC_INFORMATION_SIZE = 0x30

# the protection constants, without the modifiers (guard, nocache, writecombine...)
PAGE_PROTECTION_MASK = 0xff

_PAGE_TO_PERMS = {
    PAGE_NOACCESS          : UC_PROT_NONE,
    PAGE_READONLY          : UC_PROT_READ,
    PAGE_READWRITE         : UC_PROT_READ | UC_PROT_WRITE,
    PAGE_WRITECOPY         : UC_PROT_READ | UC_PROT_WRITE,
    PAGE_EXECUTE           : UC_PROT_EXEC,
    PAGE_EXECUTE_READ      : UC_PROT_READ | UC_PROT_EXEC,
    PAGE_EXECUTE_READWRITE : UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC,
    PAGE_EXECUTE_WRITECOPY : UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC
}

_PERMS_TO_PAGE = {
    UC_PROT_NONE                                      : PAGE_NOACCESS,
    UC_PROT_READ                                      : PAGE_READONLY,
    UC_PROT_WRITE                                     : PAGE_READWRITE,
    UC_PROT_READ | UC_PROT_WRITE                      : PAGE_READWRITE,
    UC_PROT_EXEC                                      : PAGE_EXECUTE,
    UC_PROT_READ | UC_PROT_EXEC                       : PAGE_EXECUTE_READ,
    UC_PROT_WRITE | UC_PROT_EXEC                      : PAGE_EXECUTE_READWRITE,
    UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC       : PAGE_EXECUTE_READWRITE
}


def _perms_of(protect: int) -> Optional[int]:
    return _PAGE_TO_PERMS.get(protect & PAGE_PROTECTION_MASK)


class Allocation:
    """An address range obtained from the system, split in runs of pages that share a state and a protection."""

    def __init__(self, base: int, size: int, protect: int, kind: int = MEM_PRIVATE) -> None:
        self.base = base
        self.end = base + size
        self.protect = protect

        # MEM_PRIVATE for virtual memory, MEM_MAPPED or MEM_IMAGE for the view of a section
        self.kind = kind

        # [start, end, state, protection]; the protection of reserved pages is 0
        self.runs: list[list[int]] = [[base, self.end, MEM_RESERVE, 0]]

    def __split(self, address: int) -> None:
        for i, (start, end, state, protect) in enumerate(self.runs):
            if start < address < end:
                self.runs[i:i + 1] = [[start, address, state, protect], [address, end, state, protect]]
                return

    def set_range(self, start: int, end: int, state: int, protect: int) -> None:
        self.__split(start)
        self.__split(end)

        for run in self.runs:
            if start <= run[0] and run[1] <= end:
                run[2], run[3] = state, protect

        merged = [self.runs[0]]

        for run in self.runs[1:]:
            if merged[-1][2:] == run[2:]:
                merged[-1][1] = run[1]
            else:
                merged.append(run)

        self.runs = merged

    def run_at(self, address: int) -> list[int]:
        return next(run for run in self.runs if run[0] <= address < run[1])

    def is_committed(self, start: int, end: int) -> bool:
        return all(run[2] == MEM_COMMIT for run in self.runs if run[0] < end and start < run[1])


class NtVirtualMemory:
    """The virtual memory of the emulated process, as seen by NT syscalls."""

    def __init__(self, ql: Qiling) -> None:
        self.ql = ql

        self.__allocations: dict[int, Allocation] = {}
        self.__bases: list[int] = []

    def find(self, address: int) -> Optional[Allocation]:
        i = bisect.bisect_right(self.__bases, address) - 1

        if i >= 0:
            allocation = self.__allocations[self.__bases[i]]

            if address < allocation.end:
                return allocation

        return None

    def __foreign_entry(self, address: int):
        """The map entry covering `address` that was not made by these syscalls."""

        return next((entry for entry in self.ql.mem.map_info if entry[0] <= address < entry[1]), None)

    def __add(self, base: int, size: int, protect: int, kind: int = MEM_PRIVATE) -> Allocation:
        self.ql.mem.map(base, size, UC_PROT_NONE, info='[nt allocation]')

        allocation = Allocation(base, size, protect, kind)
        self.__allocations[base] = allocation
        bisect.insort(self.__bases, base)

        return allocation

    def __remove(self, allocation: Allocation) -> None:
        self.ql.mem.unmap(allocation.base, allocation.end - allocation.base)

        del self.__allocations[allocation.base]
        self.__bases.remove(allocation.base)

    def commit(self, allocation: Allocation, start: int, end: int, protect: int) -> None:
        allocation.set_range(start, end, MEM_COMMIT, protect)
        self.ql.mem.protect(start, end - start, _perms_of(protect))

    def map_view(self, base: int, size: int, kind: int, protect: int) -> tuple[int, Optional[Allocation]]:
        """Take address space for the view of a section, committed with `protect`.

        Returns (status, allocation). The caller fills the view and may refine its protections with `commit`.
        """

        size = self.ql.mem.align_up(size, PAGE_SIZE)

        if base:
            if not self.ql.mem.is_available(base, size):
                return STATUS_CONFLICTING_ADDRESSES, None

        else:
            try:
                base = self.ql.mem.find_free_space(size, minaddr=LOWEST_USER_ADDRESS, align=ALLOCATION_GRANULARITY)
            except QlOutOfMemory:
                return STATUS_NO_MEMORY, None

        allocation = self.__add(base, size, protect, kind)
        self.commit(allocation, base, base + size, protect)

        return STATUS_SUCCESS, allocation

    def unmap_view(self, base: int) -> int:
        allocation = self.find(base)

        if allocation is None or allocation.base != base or allocation.kind == MEM_PRIVATE:
            return STATUS_NOT_MAPPED_VIEW

        self.__remove(allocation)

        return STATUS_SUCCESS

    def release_all(self) -> None:
        for allocation in list(self.__allocations.values()):
            self.__remove(allocation)

    def allocate(self, base: int, size: int, kind: int, protect: int) -> tuple[int, int, int]:
        """Returns (status, base, size)"""

        if not kind & (MEM_COMMIT | MEM_RESERVE) or size == 0:
            return STATUS_INVALID_PARAMETER, base, size

        if _perms_of(protect) is None:
            return STATUS_INVALID_PAGE_PROTECTION, base, size

        ql = self.ql
        allocation = self.find(base) if base else None

        if allocation is not None:
            # committing what is reserved already; reserving it again is a conflict
            start = ql.mem.align(base, PAGE_SIZE)
            end = ql.mem.align_up(base + size, PAGE_SIZE)

            if kind & MEM_RESERVE or end > allocation.end:
                return STATUS_CONFLICTING_ADDRESSES, base, size

        else:
            if base:
                start = ql.mem.align(base, ALLOCATION_GRANULARITY if kind & MEM_RESERVE else PAGE_SIZE)
                end = ql.mem.align_up(base + size, PAGE_SIZE)

                if not ql.mem.is_available(start, end - start):
                    return STATUS_CONFLICTING_ADDRESSES, base, size

            else:
                start = None
                end = ql.mem.align_up(size, PAGE_SIZE)

                try:
                    start = ql.mem.find_free_space(end, minaddr=LOWEST_USER_ADDRESS, align=ALLOCATION_GRANULARITY)
                except QlOutOfMemory:
                    return STATUS_NO_MEMORY, base, size

                end += start

            allocation = self.__add(start, end - start, protect)

        if kind & MEM_COMMIT:
            self.commit(allocation, start, end, protect)

        return STATUS_SUCCESS, start, end - start

    def free(self, base: int, size: int, kind: int) -> tuple[int, int, int]:
        """Returns (status, base, size)"""

        allocation = self.find(base)

        if allocation is None:
            # what is mapped but was not allocated here cannot be freed
            if self.__foreign_entry(base) is not None:
                return STATUS_UNABLE_TO_FREE_VM, base, size

            return STATUS_MEMORY_NOT_ALLOCATED, base, size

        # the view of a section is not virtual memory: it goes away with NtUnmapViewOfSection
        if allocation.kind != MEM_PRIVATE:
            return STATUS_UNABLE_TO_FREE_VM, base, size

        if kind == MEM_RELEASE:
            if size != 0:
                return STATUS_INVALID_PARAMETER, base, size

            if base != allocation.base:
                return STATUS_FREE_VM_NOT_AT_BASE, base, size

            released = allocation.end - allocation.base
            self.__remove(allocation)

            return STATUS_SUCCESS, base, released

        if kind == MEM_DECOMMIT:
            if size == 0 and base == allocation.base:
                size = allocation.end - allocation.base

            start = self.ql.mem.align(base, PAGE_SIZE)
            end = self.ql.mem.align_up(base + size, PAGE_SIZE)

            if size == 0 or end > allocation.end:
                return STATUS_INVALID_PARAMETER, base, size

            self.ql.mem.write(start, b'\x00' * (end - start))
            allocation.set_range(start, end, MEM_RESERVE, 0)
            self.ql.mem.protect(start, end - start, UC_PROT_NONE)

            return STATUS_SUCCESS, start, end - start

        return STATUS_INVALID_PARAMETER, base, size

    def protect(self, base: int, size: int, protect: int) -> tuple[int, int, int, int]:
        """Returns (status, base, size, old protection)"""

        perms = _perms_of(protect)

        if perms is None:
            return STATUS_INVALID_PAGE_PROTECTION, base, size, 0

        if size == 0:
            return STATUS_INVALID_PARAMETER, base, size, 0

        ql = self.ql
        start = ql.mem.align(base, PAGE_SIZE)
        end = ql.mem.align_up(base + size, PAGE_SIZE)

        allocation = self.find(start)

        if allocation is not None:
            if end > allocation.end or not allocation.is_committed(start, end):
                return STATUS_NOT_COMMITTED, base, size, 0

            old = allocation.run_at(start)[3]
            allocation.set_range(start, end, MEM_COMMIT, protect)

        else:
            entry = self.__foreign_entry(start)

            if entry is None or not ql.mem.is_mapped(start, end - start):
                return STATUS_MEMORY_NOT_ALLOCATED, base, size, 0

            old = _PERMS_TO_PAGE[entry[2]]

        ql.mem.protect(start, end - start, perms)

        return STATUS_SUCCESS, start, end - start, old

    def query(self, address: int) -> Optional[dict]:
        """Describe the region of pages around `address` that share their attributes."""

        ql = self.ql
        page = ql.mem.align(address, PAGE_SIZE)

        if page > ql.mem.max_mem_addr:
            return None

        allocation = self.find(page)

        if allocation is not None:
            start, end, state, protect = allocation.run_at(page)

            return dict(base=start, alloc_base=allocation.base, alloc_protect=allocation.protect, size=end - start,
                        state=state, protect=protect, type=allocation.kind)

        entry = self.__foreign_entry(page)

        if entry is not None:
            start, end, perms = entry[:3]
            protect = _PERMS_TO_PAGE[perms]
            image = any(image.base <= page < image.end for image in getattr(ql.loader, 'images', ()))

            return dict(base=start, alloc_base=start, alloc_protect=protect, size=end - start, state=MEM_COMMIT,
                        protect=protect, type=MEM_IMAGE if image else MEM_PRIVATE)

        # free: up to the next mapped range
        following = [entry[0] for entry in ql.mem.map_info if entry[0] > page]
        limit = following[0] if following else ql.mem.max_mem_addr + 1

        return dict(base=page, alloc_base=0, alloc_protect=0, size=limit - page, state=MEM_FREE, protect=PAGE_NOACCESS, type=0)


def memory_of(ql: Qiling) -> NtVirtualMemory:
    """The virtual memory of the process, created on first use."""

    memory = getattr(ql.os, 'nt_memory', None)

    if memory is None:
        memory = ql.os.nt_memory = NtVirtualMemory(ql)

    return memory


def unix_libraries_of(ql: Qiling) -> dict:
    """The handles of the unix halves that were asked for, by the base of the DLL they belong to"""

    libraries = getattr(ql.os, 'nt_unix_libraries', None)

    if libraries is None:
        libraries = ql.os.nt_unix_libraries = {}

    return libraries


def nt_allocate_virtual_memory(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtAllocateVirtualMemory(HANDLE Process, PVOID *Base, ULONG_PTR ZeroBits, PSIZE_T Size, ULONG Type, ULONG Protect)

    ZeroBits is not supported: the address is the first free one that fits.
    """

    if not is_current_process(ql, args[0]):
        return STATUS_INVALID_HANDLE

    base_ptr, size_ptr = args[1], args[3]

    status, base, size = memory_of(ql).allocate(ql.mem.read_ptr(base_ptr, 8), ql.mem.read_ptr(size_ptr, 8), args[4] & 0xffffffff, args[5] & 0xffffffff)

    if status == STATUS_SUCCESS:
        ql.mem.write_ptr(base_ptr, base, 8)
        ql.mem.write_ptr(size_ptr, size, 8)

    return status


def nt_free_virtual_memory(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtFreeVirtualMemory(HANDLE Process, PVOID *Base, PSIZE_T Size, ULONG Type)"""

    if not is_current_process(ql, args[0]):
        return STATUS_INVALID_HANDLE

    base_ptr, size_ptr = args[1], args[2]

    status, base, size = memory_of(ql).free(ql.mem.read_ptr(base_ptr, 8), ql.mem.read_ptr(size_ptr, 8), args[3] & 0xffffffff)

    if status == STATUS_SUCCESS:
        ql.mem.write_ptr(base_ptr, base, 8)
        ql.mem.write_ptr(size_ptr, size, 8)

    return status


def nt_protect_virtual_memory(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtProtectVirtualMemory(HANDLE Process, PVOID *Base, PSIZE_T Size, ULONG NewProtect, PULONG OldProtect)"""

    if not is_current_process(ql, args[0]):
        return STATUS_INVALID_HANDLE

    base_ptr, size_ptr, old_ptr = args[1], args[2], args[4]

    status, base, size, old = memory_of(ql).protect(ql.mem.read_ptr(base_ptr, 8), ql.mem.read_ptr(size_ptr, 8), args[3] & 0xffffffff)

    if status == STATUS_SUCCESS:
        ql.mem.write_ptr(base_ptr, base, 8)
        ql.mem.write_ptr(size_ptr, size, 8)
        ql.mem.write_ptr(old_ptr, old, 4)

    return status


def nt_query_virtual_memory(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryVirtualMemory(HANDLE Process, PVOID Address, MEMORY_INFORMATION_CLASS Class, PVOID Buffer, SIZE_T Length, PSIZE_T ReturnLength)"""

    if not is_current_process(ql, args[0]):
        return STATUS_INVALID_HANDLE

    address, info_class, buffer, length, return_length = args[1], args[2] & 0xffffffff, args[3], args[4], args[5]

    # Wine's DLLs that have a unix half ask for the handle to call it by
    if info_class == MEMORY_WINE_UNIX_FUNCS:
        if length != 8:
            return STATUS_INFO_LENGTH_MISMATCH

        image = next((image for image in getattr(ql.loader, 'images', ()) if image.base == address), None)

        if image is None:
            return STATUS_DLL_NOT_FOUND

        # the handle of ntdll is 1; the others are made as they are asked for
        handles = unix_libraries_of(ql)
        ql.mem.write_ptr(buffer, handles.setdefault(address, len(handles) + 2), 8)

        return STATUS_SUCCESS

    if info_class != MEMORY_BASIC_INFORMATION_CLASS:
        return STATUS_INVALID_INFO_CLASS

    if length < MEMORY_BASIC_INFORMATION_SIZE:
        if return_length:
            ql.mem.write_ptr(return_length, MEMORY_BASIC_INFORMATION_SIZE, 8)

        return STATUS_INFO_LENGTH_MISMATCH

    info = memory_of(ql).query(address)

    if info is None:
        return STATUS_INVALID_PARAMETER

    # MEMORY_BASIC_INFORMATION
    ql.mem.write(buffer, struct.pack('<QQI4xQIII4x', info['base'], info['alloc_base'], info['alloc_protect'], info['size'],
                                     info['state'], info['protect'], info['type']))

    if return_length:
        ql.mem.write_ptr(return_length, MEMORY_BASIC_INFORMATION_SIZE, 8)

    return STATUS_SUCCESS


def register(backend: PythonBackend) -> None:
    backend.register('NtAllocateVirtualMemory')(nt_allocate_virtual_memory)
    backend.register('NtFreeVirtualMemory')(nt_free_virtual_memory)
    backend.register('NtProtectVirtualMemory')(nt_protect_virtual_memory)
    backend.register('NtQueryVirtualMemory')(nt_query_virtual_memory)
