#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""NT sections: NtCreateSection, NtMapViewOfSection and NtUnmapViewOfSection.

A section is either a PE image (SEC_IMAGE), which is how Windows loads executables and DLLs, or
data: the content of a file, or plain memory when there is no file. Views are kept by the virtual
memory manager of the process, see ntmemory.

Limits: only unnamed sections are supported, a data view is a private copy of the file taken when it
is mapped (it never writes back and does not see later changes), and only x64 images are accepted.
"""

import os
import struct

from typing import Optional

import pefile

from qiling import Qiling
from qiling.loader.loader import Image
from qiling.os.windows.const import (
    MEM_IMAGE,
    MEM_MAPPED,
    PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE,
    PAGE_READONLY,
    PAGE_READWRITE,
    STATUS_CONFLICTING_ADDRESSES,
    STATUS_IMAGE_NOT_AT_BASE,
    STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_IMAGE_FORMAT,
    STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER,
    STATUS_INVALID_VIEW_SIZE,
    STATUS_MAPPED_ALIGNMENT,
    STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_NOT_SAME_DEVICE,
    STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_SUCCESS
)
from qiling.os.windows.handle import Handle
from qiling.os.windows.ntfile import NtFile
from qiling.os.windows.ntinfo import image_information
from qiling.os.windows.nthandles import NtCloseable, is_current_process, lookup_handle
from qiling.os.windows.ntmemory import ALLOCATION_GRANULARITY, PAGE_SIZE, memory_of
from qiling.os.windows.ntsyscall import NtSyscallArgs, PythonBackend

# section allocation attributes
SEC_COMMIT = 0x08000000
SEC_IMAGE  = 0x01000000

# SECTION_INFORMATION_CLASS
SECTION_BASIC_INFORMATION = 0
SECTION_IMAGE_INFORMATION = 1

IMAGE_FILE_MACHINE_AMD64     = 0x8664
IMAGE_FILE_RELOCS_STRIPPED   = 0x0001

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ    = 0x40000000
IMAGE_SCN_MEM_WRITE   = 0x80000000


class NtSection(NtCloseable):
    """What a section handle refers to."""

    def __init__(self, host_path: Optional[str], image: bool, size: int, protect: int) -> None:
        self.host_path = host_path
        self.image = image
        self.size = size
        self.protect = protect

    def close(self) -> None:
        pass


def _section_protect(characteristics: int) -> int:
    execute = bool(characteristics & IMAGE_SCN_MEM_EXECUTE)
    write = bool(characteristics & IMAGE_SCN_MEM_WRITE)

    if execute and write:
        return PAGE_EXECUTE_READWRITE

    if execute:
        return PAGE_EXECUTE_READ

    if write:
        return PAGE_READWRITE

    return PAGE_READONLY


def nt_create_section(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtCreateSection(PHANDLE Section, ACCESS_MASK Access, POBJECT_ATTRIBUTES Attributes, PLARGE_INTEGER MaximumSize,
    ULONG PageProtection, ULONG AllocationAttributes, HANDLE File)"""

    out, access, size_ptr, protect, attributes, file_handle = args[0], args[1] & 0xffffffff, args[3], args[4] & 0xffffffff, args[5] & 0xffffffff, args[6]

    file = None

    if file_handle:
        handle = lookup_handle(ql, file_handle)

        if handle is None:
            return STATUS_INVALID_HANDLE

        file = handle.obj

        if not isinstance(file, NtFile) or file.directory:
            return STATUS_OBJECT_TYPE_MISMATCH

    if attributes & SEC_IMAGE:
        if file is None:
            return STATUS_INVALID_HANDLE

        try:
            pe = pefile.PE(file.host_path, fast_load=True)
        except pefile.PEFormatError:
            return STATUS_INVALID_IMAGE_FORMAT

        if pe.FILE_HEADER.Machine != IMAGE_FILE_MACHINE_AMD64:
            return STATUS_INVALID_IMAGE_FORMAT

        section = NtSection(file.host_path, True, pe.OPTIONAL_HEADER.SizeOfImage, protect)

    else:
        size = ql.mem.read_ptr(size_ptr, 8) if size_ptr else 0

        # no size, or none given, is the size of the file
        if size == 0 and file:
            size = os.path.getsize(file.host_path)

        if size == 0:
            return STATUS_INVALID_PARAMETER

        section = NtSection(file.host_path if file else None, False, size, protect)

    handle = Handle(obj=section, permissions=access)
    ql.os.handle_manager.append(handle)

    ql.mem.write_ptr(out, handle.id, 8)

    return STATUS_SUCCESS


def _map_image(ql: Qiling, section: NtSection, requested: int) -> tuple[int, int, int]:
    """Returns (status, base, size)"""

    memory = memory_of(ql)

    pe = pefile.PE(section.host_path, fast_load=True)
    pe.parse_data_directories()

    preferred = pe.OPTIONAL_HEADER.ImageBase
    size = ql.mem.align_up(pe.OPTIONAL_HEADER.SizeOfImage, PAGE_SIZE)

    status, allocation = memory.map_view(requested or preferred, size, MEM_IMAGE, PAGE_READONLY)

    # the preferred base is only a wish, unless the caller asked for a base of its own
    if allocation is None and not requested:
        status, allocation = memory.map_view(0, size, MEM_IMAGE, PAGE_READONLY)

    if allocation is None:
        return status, requested, size

    base = allocation.base

    if base != preferred:
        if pe.FILE_HEADER.Characteristics & IMAGE_FILE_RELOCS_STRIPPED:
            memory.unmap_view(base)

            return STATUS_CONFLICTING_ADDRESSES, requested, size

        # the image is left as it is in the file: STATUS_IMAGE_NOT_AT_BASE tells the caller (Wine's loader) to relocate it

    ql.mem.write(base, bytes(pe.get_memory_mapped_image()))

    for pe_section in pe.sections:
        start = ql.mem.align(base + pe_section.VirtualAddress, PAGE_SIZE)
        end = ql.mem.align_up(base + pe_section.VirtualAddress + max(pe_section.Misc_VirtualSize, pe_section.SizeOfRawData), PAGE_SIZE)

        memory.commit(allocation, start, min(end, allocation.end), _section_protect(pe_section.Characteristics))

    if hasattr(ql.loader, 'images'):
        ql.loader.images.append(Image(base, base + size, os.path.abspath(section.host_path)))

    # whoever wants to know about the exports of the images that get mapped (api hooks)
    exports = {symbol.name.decode(): base + symbol.address for symbol in getattr(getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', ()) if symbol.name and not symbol.forwarder}

    for listener in getattr(ql.os, 'nt_image_listeners', ()):
        listener(exports)

    return (STATUS_SUCCESS if base == preferred else STATUS_IMAGE_NOT_AT_BASE), base, size


def _map_data(ql: Qiling, section: NtSection, requested: int, offset: int, size: int, protect: int) -> tuple[int, int, int]:
    if offset % ALLOCATION_GRANULARITY:
        return STATUS_MAPPED_ALIGNMENT, requested, size

    if size == 0:
        size = section.size - offset

    if offset >= section.size or offset + size > section.size:
        return STATUS_INVALID_VIEW_SIZE, requested, size

    content = b''

    if section.host_path:
        with open(section.host_path, 'rb') as f:
            f.seek(offset)
            content = f.read(size)

    status, allocation = memory_of(ql).map_view(requested, size, MEM_MAPPED, protect or section.protect)

    if allocation is None:
        return status, requested, size

    ql.mem.write(allocation.base, content)

    return STATUS_SUCCESS, allocation.base, allocation.end - allocation.base


def nt_map_view_of_section(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtMapViewOfSection(HANDLE Section, HANDLE Process, PVOID *Base, ULONG_PTR ZeroBits, SIZE_T CommitSize,
    PLARGE_INTEGER SectionOffset, PSIZE_T ViewSize, SECTION_INHERIT Inherit, ULONG AllocationType, ULONG Protect)

    ZeroBits and the inheritance are not supported.
    """

    handle = lookup_handle(ql, args[0])

    if handle is None or not is_current_process(ql, args[1]):
        return STATUS_INVALID_HANDLE

    section = handle.obj

    if not isinstance(section, NtSection):
        return STATUS_OBJECT_TYPE_MISMATCH

    base_ptr, offset_ptr, size_ptr, protect = args[2], args[5], args[6], args[9] & 0xffffffff

    requested = ql.mem.read_ptr(base_ptr, 8)
    offset = ql.mem.read_ptr(offset_ptr, 8) if offset_ptr else 0
    size = ql.mem.read_ptr(size_ptr, 8)

    if section.image:
        status, base, size = _map_image(ql, section, requested)
    else:
        status, base, size = _map_data(ql, section, requested, offset, size, protect)

    if status in (STATUS_SUCCESS, STATUS_IMAGE_NOT_AT_BASE):
        ql.mem.write_ptr(base_ptr, base, 8)
        ql.mem.write_ptr(size_ptr, size, 8)

    return status


def nt_open_section(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtOpenSection(PHANDLE Section, ACCESS_MASK Access, POBJECT_ATTRIBUTES Attributes): sections that have a name are not supported"""

    return STATUS_OBJECT_NAME_NOT_FOUND


def nt_are_mapped_files_the_same(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtAreMappedFilesTheSame(PVOID Address1, PVOID Address2): whether two addresses are in views of the same file. Only the
    images the emulator knows of (`ql.loader.images`) have a file to tell."""

    images = getattr(ql.loader, 'images', [])
    found = [next((image for image in images if image.base <= address < image.end), None) for address in (args[0], args[1])]

    if None in found:
        return STATUS_CONFLICTING_ADDRESSES

    return STATUS_SUCCESS if found[0].path == found[1].path else STATUS_NOT_SAME_DEVICE


def nt_unmap_view_of_section(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtUnmapViewOfSection(HANDLE Process, PVOID Base)"""

    if not is_current_process(ql, args[0]):
        return STATUS_INVALID_HANDLE

    memory = memory_of(ql)
    base = args[1]

    allocation = memory.find(base)
    image = allocation is not None and allocation.kind == MEM_IMAGE

    status = memory.unmap_view(base)

    if status == STATUS_SUCCESS and image and hasattr(ql.loader, 'images'):
        ql.loader.images[:] = [entry for entry in ql.loader.images if entry.base != base]

    return status


def nt_query_section(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQuerySection(HANDLE Section, SECTION_INFORMATION_CLASS Class, PVOID Information, SIZE_T Length, PSIZE_T ReturnLength)"""

    handle = lookup_handle(ql, args[0])

    if handle is None:
        return STATUS_INVALID_HANDLE

    section = handle.obj

    if not isinstance(section, NtSection):
        return STATUS_OBJECT_TYPE_MISMATCH

    info_class, buffer, length, return_length = args[1] & 0xffffffff, args[2], args[3], args[4]

    if info_class == SECTION_BASIC_INFORMATION:
        # SECTION_BASIC_INFORMATION: base address (a section has none), attributes and size
        data = struct.pack('<QI4xQ', 0, SEC_IMAGE if section.image else SEC_COMMIT, section.size)

    elif info_class == SECTION_IMAGE_INFORMATION:
        if not section.image:
            return STATUS_INVALID_PARAMETER

        data = image_information(section.host_path)

    else:
        return STATUS_INVALID_INFO_CLASS

    if return_length:
        ql.mem.write_ptr(return_length, len(data), 8)

    if length < len(data):
        return STATUS_INFO_LENGTH_MISMATCH

    ql.mem.write(buffer, data)

    return STATUS_SUCCESS


def register(backend: PythonBackend) -> None:
    backend.register('NtCreateSection')(nt_create_section)
    backend.register('NtMapViewOfSection')(nt_map_view_of_section)
    backend.register('NtOpenSection')(nt_open_section)
    backend.register('NtAreMappedFilesTheSame')(nt_are_mapped_files_the_same)
    backend.register('NtUnmapViewOfSection')(nt_unmap_view_of_section)
    backend.register('NtQuerySection')(nt_query_section)
