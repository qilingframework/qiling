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
from qiling.os.windows.const import (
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
from qiling.os.windows.handle import Handle, HandleManager
from qiling.os.windows.nthandles import NtDirectoryObject
from qiling.os.windows.ntsync import NOTIFICATION_EVENT, SYNCHRONIZATION_EVENT, WAIT_ALL, WAIT_ANY, NtEvent, NtMutant, register
from qiling.os.windows.ntsyscall import NtSyscallDispatcher, NtSyscallTable, PythonBackend
from qiling.os.windows.thread import QlWindowsThread

TABLE = {number: name for number, name in enumerate((
    'NtCreateEvent', 'NtSetEvent', 'NtResetEvent', 'NtClearEvent', 'NtPulseEvent', 'NtCreateMutant', 'NtReleaseMutant',
    'NtWaitForSingleObject', 'NtWaitForMultipleObjects', 'NtDelayExecution', 'NtCreateSemaphore', 'NtReleaseSemaphore', 'NtOpenEvent', 'NtOpenMutant'), start=0x100)}
NUMBER = {name: number for number, name in TABLE.items()}


class NtSyncTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"

    DATA = 0x140000800     # inside the shellcode memory
    STACK = 0x140000400

    HANDLE = DATA
    PREVIOUS = DATA + 0x10
    ZERO = DATA + 0x20
    HANDLES = DATA + 0x40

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
        self.ql.mem.write_ptr(self.ZERO, 0, 8)

    def syscall(self, name: str, *args: int, stack: tuple[int, ...] = ()) -> int:
        regs = self.ql.arch.regs
        regs.eax = NUMBER[name]

        for reg, value in zip(('r10', 'rdx', 'r8', 'r9'), args):
            regs.write(reg, value)

        regs.rsp = self.STACK

        for i, value in enumerate(stack):
            self.ql.mem.write_ptr(self.STACK + 0x28 + i * 8, value)

        self.dispatcher(self.ql)

        return regs.eax

    def add(self, obj) -> int:
        handle = Handle(obj=obj)
        self.manager.append(handle)

        return handle.id

    def create_event(self, kind: int, state: bool) -> int:
        self.assertEqual(self.syscall('NtCreateEvent', self.HANDLE, 0x1f0003, 0, kind, stack=(int(state),)), STATUS_SUCCESS)

        return self.ql.mem.read_ptr(self.HANDLE, 8)

    def previous(self) -> int:
        return self.ql.mem.read_ptr(self.PREVIOUS, 4)

    def wait(self, *handles: int, all: bool = False) -> int:
        """Wait with a timeout of zero, which is a poll"""

        if len(handles) == 1:
            return self.syscall('NtWaitForSingleObject', handles[0], 0, self.ZERO)

        for i, handle in enumerate(handles):
            self.ql.mem.write_ptr(self.HANDLES + i * 8, handle, 8)

        return self.syscall('NtWaitForMultipleObjects', len(handles), self.HANDLES, WAIT_ALL if all else WAIT_ANY, 0, stack=(self.ZERO,))

    # events

    def test_an_event_is_created_with_the_state_it_is_given(self):
        self.assertEqual(self.wait(self.create_event(NOTIFICATION_EVENT, False)), STATUS_TIMEOUT)
        self.assertEqual(self.wait(self.create_event(NOTIFICATION_EVENT, True)), STATUS_SUCCESS)

    def test_set_and_reset_report_the_previous_state(self):
        event = self.create_event(NOTIFICATION_EVENT, False)

        self.assertEqual(self.syscall('NtSetEvent', event, self.PREVIOUS), STATUS_SUCCESS)
        self.assertEqual(self.previous(), 0)
        self.assertEqual(self.wait(event), STATUS_SUCCESS)

        self.assertEqual(self.syscall('NtSetEvent', event, self.PREVIOUS), STATUS_SUCCESS)
        self.assertEqual(self.previous(), 1)

        self.assertEqual(self.syscall('NtResetEvent', event, self.PREVIOUS), STATUS_SUCCESS)
        self.assertEqual(self.previous(), 1)
        self.assertEqual(self.wait(event), STATUS_TIMEOUT)

        # the previous state is optional, and so is knowing it for NtClearEvent
        self.assertEqual(self.syscall('NtSetEvent', event, 0), STATUS_SUCCESS)
        self.assertEqual(self.syscall('NtClearEvent', event), STATUS_SUCCESS)
        self.assertEqual(self.wait(event), STATUS_TIMEOUT)

    def test_a_notification_event_stays_signaled_and_a_synchronization_event_is_consumed(self):
        notification = self.create_event(NOTIFICATION_EVENT, True)
        synchronization = self.create_event(SYNCHRONIZATION_EVENT, True)

        self.assertEqual([self.wait(notification), self.wait(notification)], [STATUS_SUCCESS, STATUS_SUCCESS])
        self.assertEqual([self.wait(synchronization), self.wait(synchronization)], [STATUS_SUCCESS, STATUS_TIMEOUT])

    def test_a_pulse_leaves_the_event_not_signaled(self):
        event = self.create_event(NOTIFICATION_EVENT, False)

        self.assertEqual(self.syscall('NtPulseEvent', event, self.PREVIOUS), STATUS_SUCCESS)
        self.assertEqual(self.previous(), 0)
        self.assertEqual(self.wait(event), STATUS_TIMEOUT)

    def test_event_requests_are_validated(self):
        mutant = self.add(NtMutant())

        self.assertEqual(self.syscall('NtCreateEvent', self.HANDLE, 0, 0, 2, stack=(0,)), STATUS_INVALID_PARAMETER)
        self.assertEqual(self.syscall('NtSetEvent', 0x1234, 0), STATUS_INVALID_HANDLE)
        self.assertEqual(self.syscall('NtSetEvent', mutant, 0), STATUS_OBJECT_TYPE_MISMATCH)
        self.assertEqual(self.syscall('NtResetEvent', 0x1234, 0), STATUS_INVALID_HANDLE)
        self.assertEqual(self.syscall('NtPulseEvent', mutant, 0), STATUS_OBJECT_TYPE_MISMATCH)

    def named(self, name: str, root: int = 0) -> int:
        """OBJECT_ATTRIBUTES with a name, below a directory of the object namespace if there is a handle for it"""

        encoded = name.encode('utf-16le')
        self.ql.mem.write(self.DATA + 0x160, encoded)
        self.ql.mem.write(self.DATA + 0x130, struct.pack('<HHIQ', len(encoded), len(encoded), 0, self.DATA + 0x160))
        self.ql.mem.write(self.DATA + 0x100, struct.pack('<IIQQ', 0x30, 0, root, self.DATA + 0x130) + b'\x00' * 16)

        return self.DATA + 0x100

    def test_objects_with_a_name_are_shared_by_whoever_asks_for_that_name_whatever_its_case(self):
        self.assertEqual(self.syscall('NtCreateEvent', self.HANDLE, 0, self.named('\\BaseNamedObjects\\Shared'), NOTIFICATION_EVENT, stack=(0,)), STATUS_SUCCESS)
        first = self.ql.mem.read_ptr(self.HANDLE, 8)

        # the second creation gets the same object, and is told that it existed
        self.assertEqual(self.syscall('NtCreateEvent', self.HANDLE, 0, self.named('\\basenamedobjects\\SHARED'), NOTIFICATION_EVENT, stack=(1,)), STATUS_OBJECT_NAME_EXISTS)
        second = self.ql.mem.read_ptr(self.HANDLE, 8)

        self.assertNotEqual(first, second)
        self.assertIs(self.manager.get(first).obj, self.manager.get(second).obj)

        # and so is the one that opens it
        self.assertEqual(self.syscall('NtOpenEvent', self.HANDLE, 0, self.named('\\BaseNamedObjects\\shared')), STATUS_SUCCESS)
        self.assertIs(self.manager.get(self.ql.mem.read_ptr(self.HANDLE, 8)).obj, self.manager.get(first).obj)

        # it is not signaled, as the first creation said
        self.assertEqual(self.wait(second), STATUS_TIMEOUT)

    def test_a_name_under_a_directory_handle_is_below_that_directory(self):
        directory = self.add(NtDirectoryObject('\\BaseNamedObjects'))

        self.assertEqual(self.syscall('NtCreateMutant', self.HANDLE, 0, self.named('Under', directory), 0), STATUS_SUCCESS)
        self.assertEqual(self.syscall('NtOpenMutant', self.HANDLE, 0, self.named('\\BaseNamedObjects\\under')), STATUS_SUCCESS)

    def test_a_name_that_nothing_has_is_not_found_and_a_name_has_one_kind_of_object(self):
        self.assertEqual(self.syscall('NtOpenEvent', self.HANDLE, 0, self.named('\\BaseNamedObjects\\Nothing')), STATUS_OBJECT_NAME_NOT_FOUND)
        self.assertEqual(self.syscall('NtOpenEvent', self.HANDLE, 0, 0), STATUS_INVALID_PARAMETER)

        self.assertEqual(self.syscall('NtCreateMutant', self.HANDLE, 0, self.named('\\BaseNamedObjects\\Kind'), 0), STATUS_SUCCESS)

        self.assertEqual(self.syscall('NtOpenEvent', self.HANDLE, 0, self.named('\\BaseNamedObjects\\Kind')), STATUS_OBJECT_TYPE_MISMATCH)
        self.assertEqual(self.syscall('NtCreateEvent', self.HANDLE, 0, self.named('\\BaseNamedObjects\\Kind'), NOTIFICATION_EVENT, stack=(0,)), STATUS_OBJECT_TYPE_MISMATCH)

        # semaphores

    def test_a_semaphore_lets_as_many_waits_through_as_its_count(self):
        self.assertEqual(self.syscall('NtCreateSemaphore', self.HANDLE, 0x1f0003, 0, 2, stack=(3,)), STATUS_SUCCESS)
        semaphore = self.ql.mem.read_ptr(self.HANDLE, 8)

        self.assertEqual([self.wait(semaphore) for _ in range(3)], [STATUS_SUCCESS, STATUS_SUCCESS, STATUS_TIMEOUT])

        # releasing adds to the count and reports what it was
        self.assertEqual(self.syscall('NtReleaseSemaphore', semaphore, 3, self.PREVIOUS), STATUS_SUCCESS)
        self.assertEqual(self.previous(), 0)
        self.assertEqual([self.wait(semaphore) for _ in range(4)], [STATUS_SUCCESS] * 3 + [STATUS_TIMEOUT])

    def test_a_semaphore_cannot_go_over_its_maximum_and_is_validated(self):
        self.syscall('NtCreateSemaphore', self.HANDLE, 0, 0, 1, stack=(2,))
        semaphore = self.ql.mem.read_ptr(self.HANDLE, 8)

        self.assertEqual(self.syscall('NtReleaseSemaphore', semaphore, 2, 0), STATUS_SEMAPHORE_LIMIT_EXCEEDED)
        self.assertEqual(self.syscall('NtReleaseSemaphore', semaphore, 0, 0), STATUS_INVALID_PARAMETER)
        self.assertEqual(self.syscall('NtReleaseSemaphore', 0x1234, 1, 0), STATUS_INVALID_HANDLE)

        # the initial count may not be over the maximum, which has to be positive
        self.assertEqual(self.syscall('NtCreateSemaphore', self.HANDLE, 0, 0, 3, stack=(2,)), STATUS_INVALID_PARAMETER)
        self.assertEqual(self.syscall('NtCreateSemaphore', self.HANDLE, 0, 0, 0, stack=(0,)), STATUS_INVALID_PARAMETER)

        event = self.add(NtEvent(NOTIFICATION_EVENT, True))
        self.assertEqual(self.syscall('NtReleaseSemaphore', event, 1, 0), STATUS_OBJECT_TYPE_MISMATCH)

    # mutants

    def test_a_mutant_is_owned_by_its_creator_and_is_recursive(self):
        self.assertEqual(self.syscall('NtCreateMutant', self.HANDLE, 0x1f0001, 0, 1), STATUS_SUCCESS)
        mutant = self.ql.mem.read_ptr(self.HANDLE, 8)
        owner = self.manager.get(mutant).obj

        self.assertIs(owner.owner, self.ql.os.thread_manager.cur_thread)

        # the thread that owns it may acquire it again; the count the system reports is 1 for a free mutant, 0 if owned once
        self.assertEqual(self.wait(mutant), STATUS_SUCCESS)

        self.assertEqual(self.syscall('NtReleaseMutant', mutant, self.PREVIOUS), STATUS_SUCCESS)
        self.assertEqual(self.previous(), (1 << 32) - 1)

        self.assertIsNotNone(owner.owner)

        self.assertEqual(self.syscall('NtReleaseMutant', mutant, self.PREVIOUS), STATUS_SUCCESS)
        self.assertEqual(self.previous(), 0)

        self.assertIsNone(owner.owner)
        self.assertEqual(self.ql.os.thread_manager.cur_thread.mutants, [])

    def test_a_mutant_that_is_not_owned_cannot_be_released(self):
        self.assertEqual(self.syscall('NtCreateMutant', self.HANDLE, 0, 0, 0), STATUS_SUCCESS)
        mutant = self.ql.mem.read_ptr(self.HANDLE, 8)

        self.assertEqual(self.syscall('NtReleaseMutant', mutant, 0), STATUS_MUTANT_NOT_OWNED)

    def test_a_mutant_owned_by_another_thread_is_not_signaled(self):
        other = QlWindowsThread(self.ql)
        mutant = NtMutant()
        mutant.acquire(other)

        handle = self.add(mutant)

        self.assertEqual(self.wait(handle), STATUS_TIMEOUT)
        self.assertEqual(self.syscall('NtReleaseMutant', handle, 0), STATUS_MUTANT_NOT_OWNED)

    def test_a_mutant_that_was_abandoned_says_so_once(self):
        other = QlWindowsThread(self.ql)
        mutant = NtMutant()
        mutant.acquire(other)
        mutant.abandon()

        handle = self.add(mutant)

        self.assertEqual(self.wait(handle), STATUS_ABANDONED_WAIT_0)
        self.assertEqual(self.syscall('NtReleaseMutant', handle, 0), STATUS_SUCCESS)
        self.assertEqual(self.wait(handle), STATUS_SUCCESS)

    # waits

    def test_waiting_for_a_thread_is_over_once_it_has_ended(self):
        thread = QlWindowsThread(self.ql)
        handle = self.add(thread)

        self.assertEqual(self.wait(handle), STATUS_TIMEOUT)

        thread.stop()

        self.assertEqual(self.wait(handle), STATUS_SUCCESS)

    def test_waiting_for_any_object_answers_with_the_index_of_the_first_signaled(self):
        first, second, third = (self.add(NtEvent(NOTIFICATION_EVENT, state)) for state in (False, True, True))

        self.assertEqual(self.wait(first, second, third), 1)
        self.assertEqual(self.wait(first, third, second), 1)
        self.assertEqual(self.wait(first), STATUS_TIMEOUT)

    def test_waiting_for_all_objects_takes_every_one_of_them_or_none(self):
        events = [self.add(NtEvent(SYNCHRONIZATION_EVENT, state)) for state in (True, False)]

        self.assertEqual(self.wait(*events, all=True), STATUS_TIMEOUT)

        # nothing was consumed by the wait that did not end
        self.assertTrue(self.manager.get(events[0]).obj.state)

        self.syscall('NtSetEvent', events[1], 0)

        self.assertEqual(self.wait(*events, all=True), STATUS_SUCCESS)
        self.assertFalse(any(self.manager.get(event).obj.state for event in events))

    def test_waits_are_validated(self):
        event = self.add(NtEvent(NOTIFICATION_EVENT, True))

        self.assertEqual(self.wait(0x1234), STATUS_INVALID_HANDLE)
        self.assertEqual(self.wait(event, 0x1234), STATUS_INVALID_HANDLE)
        self.assertEqual(self.wait(HandleManager.STDOUT.id), STATUS_INVALID_HANDLE)

        file_like = self.add(object())

        self.assertEqual(self.wait(file_like), STATUS_OBJECT_TYPE_MISMATCH)

        self.assertEqual(self.syscall('NtWaitForMultipleObjects', 0, self.HANDLES, WAIT_ANY, 0, stack=(self.ZERO,)), STATUS_INVALID_PARAMETER_1)
        self.assertEqual(self.syscall('NtWaitForMultipleObjects', 65, self.HANDLES, WAIT_ANY, 0, stack=(self.ZERO,)), STATUS_INVALID_PARAMETER_1)
        self.assertEqual(self.syscall('NtWaitForMultipleObjects', 1, self.HANDLES, 7, 0, stack=(self.ZERO,)), STATUS_INVALID_PARAMETER_1)

    def test_a_sleep_with_no_other_thread_returns_success_without_waiting_for_real(self):
        # 1 hour, relative: the clock goes forward instead
        self.ql.mem.write_ptr(self.DATA + 0x30, (1 << 64) - 3600 * 10_000_000, 8)

        start = self.ql.os.thread_manager.now()

        self.assertEqual(self.syscall('NtDelayExecution', 0, self.DATA + 0x30), STATUS_SUCCESS)

        self.assertGreaterEqual(self.ql.os.thread_manager.now() - start, 3600 * 10 ** 9)


if __name__ == "__main__":
    unittest.main()
