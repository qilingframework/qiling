#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""NT syscalls that work on threads: NtGetNextThread, NtCreateThreadEx, NtTerminateThread, NtTerminateProcess, NtSuspendThread,
NtResumeThread and NtQueryInformationThread.

Threads are the `QlWindowsThread` objects of the cooperative scheduler (`ql.os.thread_manager`): one runs at a time,
and the others take over when it blocks, ends or has used its time slice. How a thread is made, with its stack and
TEB, depends on how the process was started, so `register` is given a function that does it.
"""

import struct

from typing import Callable, Optional

from qiling import Qiling
from qiling.exception import QlOutOfMemory
from qiling.os.windows.const import (
    STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_INFO_CLASS,
    STATUS_NO_MEMORY,
    STATUS_NO_MORE_ENTRIES,
    STATUS_NO_YIELD_PERFORMED,
    STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_SUCCESS,
    STATUS_SUSPEND_COUNT_EXCEEDED,
    STATUS_THREAD_IS_TERMINATING
)
from qiling.os.windows.handle import Handle
from qiling.os.windows.machine import current
from qiling.os.windows.nthandles import is_current_process, lookup_handle
from qiling.os.windows.ntsyscall import NtSyscallArgs, PythonBackend
from qiling.os.windows.thread import QlWindowsThread

# makes a thread that starts at a function, with an argument and a stack of a size (0 for the default one); raises
# QlOutOfMemory if it has nowhere to put it
ThreadFactory = Callable[[int, int, int], QlWindowsThread]

# THREADINFOCLASS
THREAD_BASIC_INFORMATION    = 0
THREAD_AM_I_LAST_THREAD     = 0x1c
THREAD_SUSPEND_COUNT        = 0x23

# flags of NtCreateThreadEx
THREAD_CREATE_FLAGS_CREATE_SUSPENDED = 0x1

# flags of NtGetNextThread
THREAD_GET_NEXT_FLAG_PREVIOUS_THREAD = 0x1

# the entries of a PS_ATTRIBUTE_LIST that a thread creation fills in: its client id and TEB
PS_ATTRIBUTE_TEB_ADDRESS = 0x10004
PS_ATTRIBUTE_CLIENT_ID   = 0x10003
PS_ATTRIBUTE_LIST_HEADER = 8
PS_ATTRIBUTE_SIZE        = 0x20

# a list names the attributes of one call, and a guest could claim any length
MAX_ATTRIBUTES = 32

MAXIMUM_SUSPEND_COUNT = 0x7f

# the pseudo handle of the current thread
CURRENT_THREAD = 0xfffffffffffffffe


def thread_of(ql: Qiling, value: int) -> tuple[int, Optional[QlWindowsThread]]:
    """The thread that a handle stands for: the pseudo handle of the current thread and null are that one"""

    if value in (0, CURRENT_THREAD):
        return STATUS_SUCCESS, ql.os.thread_manager.cur_thread

    handle = lookup_handle(ql, value)

    if handle is None:
        return STATUS_INVALID_HANDLE, None

    if not isinstance(handle.obj, QlWindowsThread):
        return STATUS_OBJECT_TYPE_MISMATCH, None

    return STATUS_SUCCESS, handle.obj


def teb_of(ql: Qiling, thread: QlWindowsThread) -> int:
    # threads that were not made through NT syscalls share the one TEB of the loader
    return thread.teb or ql.loader.TEB.TebAddress


# the offset of LastErrorValue in the x64 TEB
TEB_LAST_ERROR = 0x68


def set_last_error(ql: Qiling, error: int) -> int:
    """Set the last error of the current thread, for a function that fails; returns 0, the result of a function that returns FALSE or NULL"""

    ql.mem.write_ptr(teb_of(ql, ql.os.thread_manager.cur_thread) + TEB_LAST_ERROR, error, 4)

    return 0


def nt_get_next_thread(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtGetNextThread(HANDLE Process, HANDLE Thread, ACCESS_MASK Access, ULONG Attributes, ULONG Flags, PHANDLE NewThread)"""

    process, last, access, flags, new_thread = args[0], args[1], args[2] & 0xffffffff, args[4] & 0xffffffff, args[5]

    if not is_current_process(ql, process):
        return STATUS_INVALID_HANDLE

    threads = [thread for thread in ql.os.thread_manager.threads if not thread.is_stop()]

    if flags & THREAD_GET_NEXT_FLAG_PREVIOUS_THREAD:
        threads.reverse()

    if last:
        status, previous = thread_of(ql, last)

        if previous is None:
            return status

        # the threads that come after the last one; if it has ended, it is not in the list any more
        threads = threads[threads.index(previous) + 1:] if previous in threads else []

    if not threads:
        return STATUS_NO_MORE_ENTRIES

    handle = Handle(obj=threads[0], permissions=access)
    ql.os.handle_manager.append(handle)

    ql.mem.write_ptr(new_thread, handle.id, 8)

    return STATUS_SUCCESS


def _attribute_list(ql: Qiling, pointer: int, thread: QlWindowsThread) -> None:
    """Fill in what a PS_ATTRIBUTE_LIST asks to know about the new thread"""

    count = min((ql.mem.read_ptr(pointer, 8) - PS_ATTRIBUTE_LIST_HEADER) // PS_ATTRIBUTE_SIZE, MAX_ATTRIBUTES)

    values = {
        PS_ATTRIBUTE_CLIENT_ID   : struct.pack('<QQ', ql.os.profile.getint('KERNEL', 'pid'), thread.id),
        PS_ATTRIBUTE_TEB_ADDRESS : struct.pack('<Q', teb_of(ql, thread))
    }

    for i in range(count):
        entry = pointer + PS_ATTRIBUTE_LIST_HEADER + i * PS_ATTRIBUTE_SIZE
        attribute, size, value, return_length = struct.unpack('<QQQQ', bytes(ql.mem.read(entry, PS_ATTRIBUTE_SIZE)))

        if attribute in values:
            data = values[attribute][:size]

            ql.mem.write(value, data)

            if return_length:
                ql.mem.write_ptr(return_length, len(data), 8)


def nt_create_thread_ex(ql: Qiling, args: NtSyscallArgs, create: ThreadFactory) -> int:
    """NtCreateThreadEx(PHANDLE Thread, ACCESS_MASK Access, POBJECT_ATTRIBUTES Attributes, HANDLE Process, PVOID Start,
    PVOID Argument, ULONG Flags, ULONG_PTR ZeroBits, SIZE_T StackCommit, SIZE_T StackReserve, PPS_ATTRIBUTE_LIST Attributes)"""

    handle_ptr, access, process, start, argument, flags = args[0], args[1] & 0xffffffff, args[3], args[4], args[5], args[6] & 0xffffffff
    stack_commit, stack_reserve, attributes = args[8], args[9], args[10]

    if not is_current_process(ql, process):
        return STATUS_INVALID_HANDLE

    try:
        thread = create(start, argument, max(stack_commit, stack_reserve))
    except QlOutOfMemory:
        return STATUS_NO_MEMORY

    if flags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED:
        thread.suspend_count = 1

    ql.os.thread_manager.append(thread)

    handle = Handle(obj=thread, permissions=access)
    ql.os.handle_manager.append(handle)

    ql.mem.write_ptr(handle_ptr, handle.id, 8)

    if attributes:
        _attribute_list(ql, attributes, thread)

    return STATUS_SUCCESS


def terminate_thread(ql: Qiling, thread: QlWindowsThread, status: int) -> Optional[int]:
    """End a thread. Returns what a syscall that did it must return."""

    manager = ql.os.thread_manager

    thread.stop()
    thread.exit_status = status & 0xffffffff
    thread.wait = None

    # the mutants that the thread owned are abandoned
    for mutant in thread.mutants:
        mutant.abandon()

    thread.mutants.clear()

    manager.wake_waiters()

    if all(other.is_stop() for other in manager.threads):
        ql.emu_stop()

        return STATUS_SUCCESS

    if thread is manager.cur_thread:
        return manager.leave()

    return STATUS_SUCCESS


def nt_terminate_thread(ql: Qiling, args: NtSyscallArgs) -> Optional[int]:
    """NtTerminateThread(HANDLE Thread, NTSTATUS ExitStatus)"""

    status, thread = thread_of(ql, args[0])

    if thread is None:
        return status

    if thread.is_stop():
        return STATUS_THREAD_IS_TERMINATING

    return terminate_thread(ql, thread, args[1])


def nt_terminate_process(ql: Qiling, args: NtSyscallArgs) -> Optional[int]:
    """NtTerminateProcess(HANDLE Process, NTSTATUS ExitStatus): with no process, the other threads are ended and the caller goes
    on; with the current one, everything stops and the status is the exit code"""

    process, status = args[0], args[1] & 0xffffffff

    if process == 0:
        manager = ql.os.thread_manager

        for thread in manager.threads:
            if thread is not manager.cur_thread and not thread.is_stop():
                terminate_thread(ql, thread, status)

        return STATUS_SUCCESS

    if not is_current_process(ql, process):
        return STATUS_INVALID_HANDLE

    ql.os.exit_code = status
    ql.emu_stop()

    return STATUS_SUCCESS


def nt_yield_execution(ql: Qiling, args: NtSyscallArgs) -> Optional[int]:
    """NtYieldExecution(): let another thread run; STATUS_NO_YIELD_PERFORMED if there is none"""

    # leave() returns a status only when no other thread could take over
    return STATUS_NO_YIELD_PERFORMED if ql.os.thread_manager.leave(STATUS_SUCCESS) is not None else None


def nt_suspend_thread(ql: Qiling, args: NtSyscallArgs) -> Optional[int]:
    """NtSuspendThread(HANDLE Thread, PULONG PreviousSuspendCount)"""

    status, thread = thread_of(ql, args[0])

    if thread is None:
        return status

    if thread.is_stop():
        return STATUS_THREAD_IS_TERMINATING

    if thread.suspend_count >= MAXIMUM_SUSPEND_COUNT:
        return STATUS_SUSPEND_COUNT_EXCEEDED

    if args[1]:
        ql.mem.write_ptr(args[1], thread.suspend_count, 4)

    thread.suspend_count += 1

    # a thread that suspends itself stops here, and goes on with success once it is resumed
    if thread is ql.os.thread_manager.cur_thread:
        return ql.os.thread_manager.leave(STATUS_SUCCESS)

    return STATUS_SUCCESS


def nt_resume_thread(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtResumeThread(HANDLE Thread, PULONG PreviousSuspendCount)"""

    status, thread = thread_of(ql, args[0])

    if thread is None:
        return status

    if args[1]:
        ql.mem.write_ptr(args[1], thread.suspend_count, 4)

    if thread.suspend_count:
        thread.suspend_count -= 1

    return STATUS_SUCCESS


def nt_query_information_thread(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtQueryInformationThread(HANDLE Thread, THREADINFOCLASS Class, PVOID Information, ULONG Length, PULONG ReturnLength)"""

    status, thread = thread_of(ql, args[0])

    if thread is None:
        return status

    info_class, buffer, length, return_length = args[1] & 0xffffffff, args[2], args[3] & 0xffffffff, args[4]

    if info_class == THREAD_BASIC_INFORMATION:
        # exit status, the TEB, the client id (process, thread), affinity, priority and base priority
        affinity = (1 << current(ql)[1].threads) - 1

        data = struct.pack('<I4xQQQQii', thread.exit_status, teb_of(ql, thread), ql.os.profile.getint('KERNEL', 'pid'), thread.id, affinity, 8, 8)

    elif info_class == THREAD_AM_I_LAST_THREAD:
        data = struct.pack('<I', int(all(other is thread or other.is_stop() for other in ql.os.thread_manager.threads)))

    elif info_class == THREAD_SUSPEND_COUNT:
        data = struct.pack('<I', thread.suspend_count)

    else:
        return STATUS_INVALID_INFO_CLASS

    if return_length:
        ql.mem.write_ptr(return_length, len(data), 4)

    if length < len(data):
        return STATUS_INFO_LENGTH_MISMATCH

    ql.mem.write(buffer, data)

    return STATUS_SUCCESS


def register(backend: PythonBackend, create: ThreadFactory) -> None:
    backend.register('NtGetNextThread')(nt_get_next_thread)
    backend.register('NtCreateThreadEx')(lambda ql, args: nt_create_thread_ex(ql, args, create))
    backend.register('NtTerminateThread')(nt_terminate_thread)
    backend.register('NtTerminateProcess')(nt_terminate_process)
    backend.register('NtYieldExecution')(nt_yield_execution)
    backend.register('NtSuspendThread')(nt_suspend_thread)
    backend.register('NtResumeThread')(nt_resume_thread)
    backend.register('NtQueryInformationThread')(nt_query_information_thread)
