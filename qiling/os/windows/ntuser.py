#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""The syscalls of win32u (NtUser*): what user32 asks for when a program uses the clipboard.

Wine's win32u is split like ntdll: the PE half only issues the syscalls, and its unix half, which Qiling plays here, keeps the
state (windows, clipboard...) in wineserver. There is no window system in the emulator, so what exists is the clipboard of
the process (formats and their data, one thread at a time having it open) and the initialization user32 does at startup.

The functions that return a BOOL, a HANDLE or an INT return it as the syscall result; those that fail set the last error of
the thread, as win32u does. Layouts are those of Wine 10.0 (include/ntuser.h).
"""

import struct

from typing import Optional

from qiling import Qiling
from qiling.os.windows.const import ERROR_CLIPBOARD_NOT_OPEN, STATUS_SUCCESS, STATUS_UNSUCCESSFUL
from qiling.os.windows.ntsyscall import NtSyscallArgs, PythonBackend, Wide
from qiling.os.windows.ntthread import teb_of

ERROR_ACCESS_DENIED = 5

# the offset of LastErrorValue in the x64 TEB
TEB_LAST_ERROR = 0x68

# NTSTATUS that carries a Win32 error, as wine's server returns them
STATUS_WIN32 = 0xc0010000

# the format of struct get_clipboard_params: data, size, data_size, seqno, data_only; and set_clipboard_params: data, size, cache_only, seqno
GET_CLIPBOARD_PARAMS = '<QQQII'
SET_CLIPBOARD_PARAMS = '<QQII'


class NtClipboard:
    """The clipboard of the process"""

    def __init__(self) -> None:
        self.owner = None           # the thread that has it open
        self.window = 0
        self.formats: dict[int, tuple[bytes, int, int]] = {}    # format -> data, handle the program gave, sequence number
        self.seqno = 0


def clipboard_of(ql: Qiling) -> NtClipboard:
    clipboard = getattr(ql.os, 'nt_clipboard', None)

    if clipboard is None:
        clipboard = ql.os.nt_clipboard = NtClipboard()

    return clipboard


def _fail(ql: Qiling, error: int) -> int:
    """Set the last error of the current thread, for a function that returns FALSE or NULL"""

    ql.mem.write_ptr(teb_of(ql, ql.os.thread_manager.cur_thread) + TEB_LAST_ERROR, error, 4)

    return 0


def _is_open(ql: Qiling) -> bool:
    return clipboard_of(ql).owner is ql.os.thread_manager.cur_thread


def nt_user_initialize_client_pfn_arrays(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtUserInitializeClientPfnArrays(const struct user_client_procs *a, *w, const void *workers, HINSTANCE user32): user32 tells
    win32u which procedures to call back; nothing here calls windows back"""

    return STATUS_SUCCESS


def nt_user_open_clipboard(ql: Qiling, args: NtSyscallArgs) -> int:
    """BOOL NtUserOpenClipboard(HWND Window, ULONG Unknown)"""

    clipboard = clipboard_of(ql)
    thread = ql.os.thread_manager.cur_thread

    if clipboard.owner not in (None, thread):
        return _fail(ql, ERROR_ACCESS_DENIED)

    clipboard.owner = thread
    clipboard.window = args[0]

    return 1


def nt_user_close_clipboard(ql: Qiling, args: NtSyscallArgs) -> int:
    """BOOL NtUserCloseClipboard()"""

    if not _is_open(ql):
        return _fail(ql, ERROR_CLIPBOARD_NOT_OPEN)

    clipboard_of(ql).owner = None

    return 1


def nt_user_empty_clipboard(ql: Qiling, args: NtSyscallArgs) -> int:
    """BOOL NtUserEmptyClipboard()"""

    if not _is_open(ql):
        return _fail(ql, ERROR_CLIPBOARD_NOT_OPEN)

    clipboard = clipboard_of(ql)
    clipboard.formats.clear()
    clipboard.seqno += 1

    return 1


def nt_user_count_clipboard_formats(ql: Qiling, args: NtSyscallArgs) -> int:
    """INT NtUserCountClipboardFormats()"""

    return len(clipboard_of(ql).formats)


def nt_user_is_clipboard_format_available(ql: Qiling, args: NtSyscallArgs) -> int:
    """BOOL NtUserIsClipboardFormatAvailable(UINT Format)"""

    return int(args[0] & 0xffffffff in clipboard_of(ql).formats)


def nt_user_set_clipboard_data(ql: Qiling, args: NtSyscallArgs) -> int:
    """NTSTATUS NtUserSetClipboardData(UINT Format, HANDLE Data, struct set_clipboard_params *Params): `Data` is the handle that the
    program gave, which GetClipboardData gives back; the bytes are those user32 marshalled"""

    format, handle, params = args[0] & 0xffffffff, args[1], args[2]
    data, size, cache_only, seqno = struct.unpack(SET_CLIPBOARD_PARAMS, bytes(ql.mem.read(params, struct.calcsize(SET_CLIPBOARD_PARAMS))))

    clipboard = clipboard_of(ql)

    # user32 caches the handle it made from data it got
    if cache_only:
        entry = clipboard.formats.get(format)

        if entry is None or entry[2] != seqno:
            return STATUS_UNSUCCESSFUL

        clipboard.formats[format] = (entry[0], handle, seqno)

        return STATUS_SUCCESS

    if not _is_open(ql):
        return STATUS_WIN32 | ERROR_CLIPBOARD_NOT_OPEN

    clipboard.seqno += 1
    clipboard.formats[format] = (bytes(ql.mem.read(data, size)) if data else b'', handle, clipboard.seqno)

    return STATUS_SUCCESS


def nt_user_get_clipboard_data(ql: Qiling, args: NtSyscallArgs) -> Optional[int]:
    """HANDLE NtUserGetClipboardData(UINT Format, struct get_clipboard_params *Params): the handle that was set, if the process set one"""

    format, params = args[0] & 0xffffffff, args[1]

    if not _is_open(ql):
        return Wide(_fail(ql, ERROR_CLIPBOARD_NOT_OPEN))

    entry = clipboard_of(ql).formats.get(format)

    # nothing to give: size and data_size are zero for user32, which ends its loop
    ql.mem.write_ptr(params + 8, len(entry[0]) if entry else 0, 8)
    ql.mem.write_ptr(params + 16, 0, 8)

    return Wide(entry[1] if entry else 0)


def nt_user_get_system_dpi_for_process(ql: Qiling, args: NtSyscallArgs) -> int:
    """UINT NtUserGetSystemDpiForProcess(HANDLE Process)"""

    return 96


def register(backend: PythonBackend) -> None:
    backend.register('NtUserInitializeClientPfnArrays')(nt_user_initialize_client_pfn_arrays)
    backend.register('NtUserOpenClipboard')(nt_user_open_clipboard)
    backend.register('NtUserCloseClipboard')(nt_user_close_clipboard)
    backend.register('NtUserEmptyClipboard')(nt_user_empty_clipboard)
    backend.register('NtUserCountClipboardFormats')(nt_user_count_clipboard_formats)
    backend.register('NtUserIsClipboardFormatAvailable')(nt_user_is_clipboard_format_available)
    backend.register('NtUserSetClipboardData')(nt_user_set_clipboard_data)
    backend.register('NtUserGetClipboardData')(nt_user_get_clipboard_data)
    backend.register('NtUserGetSystemDpiForProcess')(nt_user_get_system_dpi_for_process)
