#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""NT locale syscalls: NtInitializeNlsFiles, NtGetNlsSectionPtr, NtQueryDefaultLocale,
NtQueryDefaultUILanguage and NtQueryInstallUILanguage.

Wine's ntdll gets its national language support data (locale, case mapping, code pages, normalization and
sort keys) as memory mapped files, which are the `*.nls` files of Wine. They are looked up in the directory
that the `nlsdir` entry of the `[WINE]` profile section names, by default the system directory, where
examples/scripts/winecollector.py puts them. Each file is mapped once, read only, and shared.

The languages are those of the `[SYSTEM]` and `[USER]` sections of the profile.
"""

import ntpath
import os

from typing import Optional

from qiling import Qiling
from qiling.os.windows.const import (
    MEM_MAPPED,
    PAGE_READONLY,
    STATUS_INVALID_PARAMETER_1,
    STATUS_MAPPED_FILE_SIZE_ZERO,
    STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_SUCCESS,
    STATUS_UNSUCCESSFUL
)
from qiling.os.windows.ntmemory import memory_of
from qiling.os.windows.ntsyscall import NtSyscallArgs, PythonBackend

# the kinds of tables, as NtGetNlsSectionPtr is asked for them
NLS_SECTION_SORTKEYS  = 9
NLS_SECTION_CASEMAP   = 10
NLS_SECTION_CODEPAGE  = 11
NLS_SECTION_NORMALIZE = 12

_SORTKEYS_FILE = 'sortdefault.nls'
_CASEMAP_FILE = 'l_intl.nls'
_LOCALE_FILE = 'locale.nls'

# the files of the normalization forms, by the id of the form
_NORMALIZATION_FILES = {
    1  : 'normnfc.nls',
    2  : 'normnfd.nls',
    5  : 'normnfkc.nls',
    6  : 'normnfkd.nls',
    13 : 'normidna.nls'
}


def _map_nls_file(ql: Qiling, filename: str) -> tuple[int, int, int]:
    """Map an nls file, or find it where it was mapped already: returns (status, base, size)"""

    views = getattr(ql.os, 'nls_views', None)

    if views is None:
        views = ql.os.nls_views = {}

    key = filename.casefold()

    if key in views:
        return (STATUS_SUCCESS, *views[key])

    directory = ql.os.profile.get('WINE', 'nlsdir', fallback=ql.os.winsys)
    path = ql.os.path

    host = path.virtual_to_host_path(ntpath.join(directory, filename))

    if not os.path.isfile(host):
        host = path.host_casefold_path(host)

        if host is None:
            return STATUS_OBJECT_NAME_NOT_FOUND, 0, 0

    with open(host, 'rb') as f:
        data = f.read()

    if not data:
        return STATUS_MAPPED_FILE_SIZE_ZERO, 0, 0

    status, allocation = memory_of(ql).map_view(0, len(data), MEM_MAPPED, PAGE_READONLY)

    if allocation is None:
        return status, 0, 0

    ql.mem.write(allocation.base, data)

    views[key] = (allocation.base, len(data))

    return STATUS_SUCCESS, allocation.base, len(data)


def nt_initialize_nls_files(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtInitializeNlsFiles(PVOID *Base, PLCID DefaultLocaleId, PLARGE_INTEGER Size)"""

    base_ptr, lcid_ptr, size_ptr = args[0], args[1], args[2]

    # the locale is known whatever happens to its table
    ql.mem.write_ptr(lcid_ptr, ql.os.profile.getint('SYSTEM', 'language'), 4)

    status, base, size = _map_nls_file(ql, _LOCALE_FILE)

    if status == STATUS_SUCCESS:
        ql.mem.write_ptr(base_ptr, base, 8)

        if size_ptr:
            ql.mem.write_ptr(size_ptr, size, 8)

    return status


def nt_get_nls_section_ptr(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtGetNlsSectionPtr(ULONG Type, ULONG Id, PVOID Unknown, PVOID *Base, PSIZE_T Size)"""

    kind, ident, base_ptr, size_ptr = args[0] & 0xffffffff, args[1] & 0xffffffff, args[3], args[4]

    filename: Optional[str]

    if kind == NLS_SECTION_SORTKEYS:
        if ident:
            return STATUS_INVALID_PARAMETER_1

        filename = _SORTKEYS_FILE

    elif kind == NLS_SECTION_CASEMAP:
        if ident:
            return STATUS_UNSUCCESSFUL

        filename = _CASEMAP_FILE

    elif kind == NLS_SECTION_CODEPAGE:
        filename = f'c_{ident:03d}.nls'

    elif kind == NLS_SECTION_NORMALIZE:
        filename = _NORMALIZATION_FILES.get(ident)

    else:
        return STATUS_INVALID_PARAMETER_1

    if filename is None:
        return STATUS_OBJECT_NAME_NOT_FOUND

    status, base, size = _map_nls_file(ql, filename)

    if status == STATUS_SUCCESS:
        ql.mem.write_ptr(base_ptr, base, 8)

        if size_ptr:
            ql.mem.write_ptr(size_ptr, size, 8)

    return status


def nt_query_default_locale(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryDefaultLocale(BOOLEAN UserProfile, PLCID DefaultLocaleId)"""

    section = 'USER' if args[0] & 0xff else 'SYSTEM'

    ql.mem.write_ptr(args[1], ql.os.profile.getint(section, 'language'), 4)

    return STATUS_SUCCESS


def nt_query_default_ui_language(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryDefaultUILanguage(LANGID *LanguageId)"""

    ql.mem.write_ptr(args[0], ql.os.profile.getint('USER', 'language') & 0xffff, 2)

    return STATUS_SUCCESS


def nt_query_install_ui_language(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryInstallUILanguage(LANGID *LanguageId)"""

    ql.mem.write_ptr(args[0], ql.os.profile.getint('SYSTEM', 'language') & 0xffff, 2)

    return STATUS_SUCCESS


def register(backend: PythonBackend) -> None:
    backend.register('NtInitializeNlsFiles')(nt_initialize_nls_files)
    backend.register('NtGetNlsSectionPtr')(nt_get_nls_section_ptr)
    backend.register('NtQueryDefaultLocale')(nt_query_default_locale)
    backend.register('NtQueryDefaultUILanguage')(nt_query_default_ui_language)
    backend.register('NtQueryInstallUILanguage')(nt_query_install_ui_language)
