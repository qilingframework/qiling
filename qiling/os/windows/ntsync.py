#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""NT syscalls for synchronization: events, mutants (mutexes) and waits, and for sleeping.

The objects are plain Python state; a thread that has to wait is blocked by the cooperative scheduler
(`QlWindowsThreadManagement.leave`), and the syscall that makes an object signaled lets the threads that wait for it
go on. Waits are timed by the clock of the thread manager, which skips ahead when every thread is waiting.

Objects may have a name, which is looked up in one flat namespace (a name of a directory of the object namespace, such as \\BaseNamedObjects,
and the name under it; case is ignored); two programs of a process that ask for the same name get the same object.

Not supported: alerts and APCs (waits are never alertable).
"""

import functools
import time

from typing import Optional, Sequence

from qiling import Qiling
from qiling.os.windows.const import (
    FILETIME_UNIX_EPOCH,
    STATUS_ABANDONED_WAIT_0,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER,
    STATUS_INVALID_PARAMETER_1,
    STATUS_MUTANT_NOT_OWNED,
    STATUS_OBJECT_NAME_EXISTS,
    STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_SEMAPHORE_LIMIT_EXCEEDED,
    STATUS_SUCCESS,
    STATUS_TIMEOUT
)
from qiling.os.windows.handle import Handle
from qiling.os.windows.nthandles import NtDirectoryObject, lookup_handle, read_unicode_string
from qiling.os.windows.ntsyscall import NtSyscallArgs, PythonBackend
from qiling.os.windows.ntthread import CURRENT_THREAD
from qiling.os.windows.thread import QlWindowsThread

# EVENT_TYPE
NOTIFICATION_EVENT    = 0
SYNCHRONIZATION_EVENT = 1

# WAIT_TYPE
WAIT_ALL = 0
WAIT_ANY = 1

MAXIMUM_WAIT_OBJECTS = 64

# 100ns units
NS_PER_UNIT = 100

# OBJECT_ATTRIBUTES: the name of the object is at 0x10
OBJECT_ATTRIBUTES_OBJECT_NAME = 0x10


class NtWaitable:
    """What threads can wait for. An object is signaled for a waiter, which may then acquire it: that is what a
    wait that is satisfied does to it."""

    def signaled(self, waiter: QlWindowsThread) -> bool:
        raise NotImplementedError

    def acquire(self, waiter: QlWindowsThread) -> None:
        raise NotImplementedError


class NtEvent(NtWaitable):
    def __init__(self, kind: int, state: bool) -> None:
        self.kind = kind
        self.state = state

    def signaled(self, waiter: QlWindowsThread) -> bool:
        return self.state

    def acquire(self, waiter: QlWindowsThread) -> None:
        # a waiter consumes the signal of a synchronization event; that of a notification event stays
        if self.kind == SYNCHRONIZATION_EVENT:
            self.state = False


class NtSemaphore(NtWaitable):
    def __init__(self, count: int, maximum: int) -> None:
        self.count = count
        self.maximum = maximum

    def signaled(self, waiter: QlWindowsThread) -> bool:
        return self.count > 0

    def acquire(self, waiter: QlWindowsThread) -> None:
        self.count -= 1


class NtMutant(NtWaitable):
    def __init__(self) -> None:
        self.owner: Optional[QlWindowsThread] = None
        self.count = 0
        self.abandoned = False

    def signaled(self, waiter: QlWindowsThread) -> bool:
        # a mutant can be acquired again by the thread that owns it
        return self.owner is None or self.owner is waiter

    def acquire(self, waiter: QlWindowsThread) -> None:
        if self.owner is None:
            waiter.mutants.append(self)

        self.owner = waiter
        self.count += 1

    def release(self) -> None:
        self.count -= 1

        if self.count == 0:
            self.owner.mutants.remove(self)
            self.owner = None

    def abandon(self) -> None:
        """The owner has terminated: the mutant is free, and whoever gets it next is told."""

        self.owner = None
        self.count = 0
        self.abandoned = True


class NtWait:
    """A wait of a thread for one or all of some objects, with an optional deadline on the clock of the thread manager, and
    the status that the wait ends with when the deadline comes"""

    def __init__(self, objects: Sequence[NtWaitable], wait_all: bool, deadline: Optional[int], on_timeout: int = STATUS_TIMEOUT) -> None:
        self.objects = objects
        self.wait_all = wait_all
        self.deadline = deadline
        self.on_timeout = on_timeout

    def poll(self, thread: QlWindowsThread) -> Optional[int]:
        """Complete the wait if it can be: the status it ends with (taking the objects, if so), or None to go on waiting."""

        objects = self.objects

        if self.wait_all:
            ready = bool(objects) and all(obj.signaled(thread) for obj in objects)
            index = 0
        else:
            index = next((i for i, obj in enumerate(objects) if obj.signaled(thread)), None)
            ready = index is not None

        if ready:
            taken = objects if self.wait_all else (objects[index],)
            abandoned = any(isinstance(obj, NtMutant) and obj.abandoned for obj in taken)

            for obj in taken:
                obj.acquire(thread)

                if isinstance(obj, NtMutant):
                    obj.abandoned = False

            return index | (STATUS_ABANDONED_WAIT_0 if abandoned else STATUS_SUCCESS)

        if self.deadline is not None and thread.ql.os.thread_manager.now() >= self.deadline:
            return self.on_timeout

        return None


def _deadline(ql: Qiling, timeout: int) -> Optional[int]:
    """The deadline, on the clock of the thread manager, of the LARGE_INTEGER that `timeout` points to: none for
    NULL, relative to now if negative, a FILETIME (an absolute time) otherwise"""

    if not timeout:
        return None

    value = ql.mem.read_ptr(timeout, 8)

    if value >= 1 << 63:
        delay = (1 << 64) - value
    else:
        delay = max(0, value - (FILETIME_UNIX_EPOCH + time.time_ns() // NS_PER_UNIT))

    return ql.os.thread_manager.now() + delay * NS_PER_UNIT


def _wait(ql: Qiling, objects: Sequence[NtWaitable], wait_all: bool, timeout: int, on_timeout: int = STATUS_TIMEOUT) -> Optional[int]:
    """Make the current thread wait for the objects. Returns the status of the syscall, or None if the thread blocked
    and another one runs."""

    manager = ql.os.thread_manager
    cur = manager.cur_thread

    cur.wait = NtWait(objects, wait_all, _deadline(ql, timeout), on_timeout)

    status = cur.wait.poll(cur)

    if status is None:
        return manager.leave()

    cur.wait = None

    return status


def _full_name(ql: Qiling, attributes: int) -> Optional[str]:
    """The name in OBJECT_ATTRIBUTES, below its root directory if it has one; None for an object that has no name"""

    if not attributes:
        return None

    name_ptr = ql.mem.read_ptr(attributes + OBJECT_ATTRIBUTES_OBJECT_NAME, 8)

    if not name_ptr:
        return None

    name = read_unicode_string(ql, name_ptr)

    root = lookup_handle(ql, ql.mem.read_ptr(attributes + 8, 8)) if ql.mem.read_ptr(attributes + 8, 8) else None

    if root is not None and isinstance(root.obj, NtDirectoryObject):
        name = root.obj.name.rstrip('\\') + '\\' + name

    return name.casefold()


def named_objects_of(ql: Qiling) -> dict:
    objects = getattr(ql.os, 'nt_named_objects', None)

    if objects is None:
        objects = ql.os.nt_named_objects = {}

    return objects


def _create_object(ql: Qiling, handle_ptr: int, access: int, attributes: int, obj: NtWaitable) -> int:
    name = _full_name(ql, attributes)
    status = STATUS_SUCCESS

    if name is not None:
        existing = named_objects_of(ql).get(name)

        if existing is None:
            named_objects_of(ql)[name] = obj
        elif type(existing) is not type(obj):
            return STATUS_OBJECT_TYPE_MISMATCH
        else:
            # the object is the one that exists, and the caller is told
            obj, status = existing, STATUS_OBJECT_NAME_EXISTS

    handle = Handle(obj=obj, permissions=access)
    ql.os.handle_manager.append(handle)

    ql.mem.write_ptr(handle_ptr, handle.id, 8)

    return status


def _object_of(ql: Qiling, value: int, kind: type) -> tuple[int, Optional[NtWaitable]]:
    handle = lookup_handle(ql, value)

    if handle is None:
        return STATUS_INVALID_HANDLE, None

    if not isinstance(handle.obj, kind):
        return STATUS_OBJECT_TYPE_MISMATCH, None

    return STATUS_SUCCESS, handle.obj


def _open_named_object(kind: type, ql: Qiling, args: NtSyscallArgs) -> int:
    name = _full_name(ql, args[2])

    if name is None:
        return STATUS_INVALID_PARAMETER

    obj = named_objects_of(ql).get(name)

    if obj is None:
        return STATUS_OBJECT_NAME_NOT_FOUND

    if not isinstance(obj, kind):
        return STATUS_OBJECT_TYPE_MISMATCH

    handle = Handle(obj=obj, permissions=args[1] & 0xffffffff)
    ql.os.handle_manager.append(handle)

    ql.mem.write_ptr(args[0], handle.id, 8)

    return STATUS_SUCCESS


def nt_create_event(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtCreateEvent(PHANDLE Handle, ACCESS_MASK Access, POBJECT_ATTRIBUTES Attributes, EVENT_TYPE Type, BOOLEAN InitialState)"""

    handle_ptr, access, attributes, kind, state = args[0], args[1] & 0xffffffff, args[2], args[3] & 0xffffffff, args[4] & 0xff

    if kind not in (NOTIFICATION_EVENT, SYNCHRONIZATION_EVENT):
        return STATUS_INVALID_PARAMETER

    return _create_object(ql, handle_ptr, access, attributes, NtEvent(kind, bool(state)))


def _write_previous(ql: Qiling, pointer: int, value: int) -> None:
    if pointer:
        ql.mem.write_ptr(pointer, value & 0xffffffff, 4)


def nt_set_event(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtSetEvent(HANDLE Event, PLONG PreviousState)"""

    status, event = _object_of(ql, args[0], NtEvent)

    if event is None:
        return status

    _write_previous(ql, args[1], int(event.state))

    event.state = True
    ql.os.thread_manager.wake_waiters()

    return STATUS_SUCCESS


def _reset_event(ql: Qiling, handle: int, previous: int) -> int:
    status, event = _object_of(ql, handle, NtEvent)

    if event is None:
        return status

    _write_previous(ql, previous, int(event.state))

    event.state = False

    return STATUS_SUCCESS


def nt_reset_event(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtResetEvent(HANDLE Event, PLONG PreviousState)"""

    return _reset_event(ql, args[0], args[1])


def nt_clear_event(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtClearEvent(HANDLE Event)"""

    return _reset_event(ql, args[0], 0)


def nt_pulse_event(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtPulseEvent(HANDLE Event, PLONG PreviousState): signal an event for the threads that wait for it now, and no others"""

    status, event = _object_of(ql, args[0], NtEvent)

    if event is None:
        return status

    _write_previous(ql, args[1], int(event.state))

    event.state = True
    ql.os.thread_manager.wake_waiters()
    event.state = False

    return STATUS_SUCCESS


def nt_create_semaphore(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtCreateSemaphore(PHANDLE Handle, ACCESS_MASK Access, POBJECT_ATTRIBUTES Attributes, LONG InitialCount, LONG MaximumCount)"""

    handle_ptr, access, attributes = args[0], args[1] & 0xffffffff, args[2]
    count, maximum = args[3] & 0xffffffff, args[4] & 0xffffffff

    # both are LONGs: the maximum has to be positive, and the initial count between zero and it
    if not 0 < maximum < 1 << 31 or count > maximum:
        return STATUS_INVALID_PARAMETER

    return _create_object(ql, handle_ptr, access, attributes, NtSemaphore(count, maximum))


def nt_release_semaphore(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtReleaseSemaphore(HANDLE Semaphore, LONG ReleaseCount, PLONG PreviousCount)"""

    status, semaphore = _object_of(ql, args[0], NtSemaphore)

    if semaphore is None:
        return status

    release = args[1] & 0xffffffff

    if not 0 < release < 1 << 31:
        return STATUS_INVALID_PARAMETER

    if semaphore.count + release > semaphore.maximum:
        return STATUS_SEMAPHORE_LIMIT_EXCEEDED

    _write_previous(ql, args[2], semaphore.count)

    semaphore.count += release
    ql.os.thread_manager.wake_waiters()

    return STATUS_SUCCESS


def nt_create_mutant(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtCreateMutant(PHANDLE Handle, ACCESS_MASK Access, POBJECT_ATTRIBUTES Attributes, BOOLEAN InitialOwner)"""

    handle_ptr, access, attributes, owned = args[0], args[1] & 0xffffffff, args[2], args[3] & 0xff

    mutant = NtMutant()

    if owned:
        mutant.acquire(ql.os.thread_manager.cur_thread)

    return _create_object(ql, handle_ptr, access, attributes, mutant)


def nt_release_mutant(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtReleaseMutant(HANDLE Mutant, PLONG PreviousCount)"""

    status, mutant = _object_of(ql, args[0], NtMutant)

    if mutant is None:
        return status

    cur = ql.os.thread_manager.cur_thread

    if mutant.owner is not cur:
        return STATUS_MUTANT_NOT_OWNED

    # the system counts the other way around: 1 for a mutant nobody owns, 0 for one owned once
    _write_previous(ql, args[1], 1 - mutant.count)

    mutant.release()

    if mutant.owner is None:
        ql.os.thread_manager.wake_waiters()

    return STATUS_SUCCESS


def _waitable(ql: Qiling, value: int) -> tuple[int, Optional[NtWaitable]]:
    if value == CURRENT_THREAD:
        return STATUS_SUCCESS, ql.os.thread_manager.cur_thread

    handle = lookup_handle(ql, value)

    if handle is None:
        return STATUS_INVALID_HANDLE, None

    if not isinstance(handle.obj, (NtWaitable, QlWindowsThread)):
        return STATUS_OBJECT_TYPE_MISMATCH, None

    return STATUS_SUCCESS, handle.obj


def nt_wait_for_single_object(ql: Qiling, args: NtSyscallArgs) -> Optional[int]:
    """NtWaitForSingleObject(HANDLE Handle, BOOLEAN Alertable, PLARGE_INTEGER Timeout)"""

    status, obj = _waitable(ql, args[0])

    if obj is None:
        return status

    return _wait(ql, (obj,), False, args[2])


def nt_wait_for_multiple_objects(ql: Qiling, args: NtSyscallArgs) -> Optional[int]:
    """NtWaitForMultipleObjects(ULONG Count, HANDLE *Handles, WAIT_TYPE Type, BOOLEAN Alertable, PLARGE_INTEGER Timeout)"""

    count, handles, wait_type, timeout = args[0] & 0xffffffff, args[1], args[2] & 0xffffffff, args[4]

    if not 0 < count <= MAXIMUM_WAIT_OBJECTS or wait_type not in (WAIT_ALL, WAIT_ANY):
        return STATUS_INVALID_PARAMETER_1

    objects = []

    for i in range(count):
        status, obj = _waitable(ql, ql.mem.read_ptr(handles + i * 8, 8))

        if obj is None:
            return status

        objects.append(obj)

    return _wait(ql, objects, wait_type == WAIT_ALL, timeout)


def nt_delay_execution(ql: Qiling, args: NtSyscallArgs) -> Optional[int]:
    """NtDelayExecution(BOOLEAN Alertable, PLARGE_INTEGER Interval): sleep, so that the other threads run meanwhile"""

    # the interval running out is what a sleep is for
    return _wait(ql, (), False, args[1], STATUS_SUCCESS)


def register(backend: PythonBackend) -> None:
    backend.register('NtCreateEvent')(nt_create_event)
    for name, kind in (('NtOpenEvent', NtEvent), ('NtOpenMutant', NtMutant), ('NtOpenSemaphore', NtSemaphore)):
        backend.register(name)(functools.partial(_open_named_object, kind))
    backend.register('NtSetEvent')(nt_set_event)
    backend.register('NtResetEvent')(nt_reset_event)
    backend.register('NtClearEvent')(nt_clear_event)
    backend.register('NtPulseEvent')(nt_pulse_event)
    backend.register('NtCreateSemaphore')(nt_create_semaphore)
    backend.register('NtReleaseSemaphore')(nt_release_semaphore)
    backend.register('NtCreateMutant')(nt_create_mutant)
    backend.register('NtReleaseMutant')(nt_release_mutant)
    backend.register('NtWaitForSingleObject')(nt_wait_for_single_object)
    backend.register('NtWaitForMultipleObjects')(nt_wait_for_multiple_objects)
    backend.register('NtDelayExecution')(nt_delay_execution)
