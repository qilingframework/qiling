#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import os
import struct
import sys
import unittest

sys.path.append("..")

from keystone import Ks, KS_ARCH_X86, KS_MODE_64

from qiling import Qiling
from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
from qiling.exception import QlOutOfMemory
from qiling.os.windows.const import (
    STATUS_ABANDONED_WAIT_0,
    STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_INFO_CLASS,
    STATUS_NO_MEMORY,
    STATUS_NO_MORE_ENTRIES,
    STATUS_NO_YIELD_PERFORMED,
    STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_PENDING,
    STATUS_SUCCESS,
    STATUS_SUSPEND_COUNT_EXCEEDED,
    STATUS_THREAD_IS_TERMINATING,
    STATUS_TIMEOUT
)
from qiling.os.windows.handle import Handle, HandleManager
from qiling.os.windows import ntsync, ntthread
from qiling.os.windows.ntsyscall import NtSyscallDispatcher, NtSyscallTable, PythonBackend
from qiling.os.windows.thread import QlWindowsThread, THREAD_STATUS

NAMES = (
    'NtGetNextThread', 'NtCreateThreadEx', 'NtTerminateThread', 'NtTerminateProcess', 'NtYieldExecution', 'NtSuspendThread', 'NtResumeThread', 'NtQueryInformationThread',
    'NtCreateEvent', 'NtSetEvent', 'NtCreateMutant', 'NtReleaseMutant', 'NtWaitForSingleObject', 'NtWaitForMultipleObjects',
    'NtDelayExecution'
)
TABLE = {number: name for number, name in enumerate(NAMES, start=0x200)}
NUMBER = {name: number for number, name in TABLE.items()}

CURRENT_PROCESS = 0xffffffffffffffff
CURRENT_THREAD  = 0xfffffffffffffffe


def make_backend(ql: Qiling) -> PythonBackend:
    """The backend with the thread and synchronization syscalls, making threads that run the scheduler's way"""

    def create(start: int, argument: int, stack_size: int) -> QlWindowsThread:
        return QlWindowsThread.create(ql, stack_size or 0x4000, start, argument, THREAD_STATUS.RUNNING)

    backend = PythonBackend()
    ntsync.register(backend)
    ntthread.register(backend, create)

    return backend


class NtThreadTest(unittest.TestCase):
    """The thread syscalls on their own, one at a time"""

    ROOTFS = "../examples/rootfs/x8664_windows"
    IMAGE = os.path.join(ROOTFS, 'bin', 'x8664_hello.exe')

    STACK_AT = 0x7ffffffde800     # inside the stack the loader sets up
    SCRATCH = 0x7ffffffdf000

    HANDLE = SCRATCH
    PREVIOUS = SCRATCH + 0x10
    OUT = SCRATCH + 0x100

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling([cls.IMAGE], cls.ROOTFS, verbose=QL_VERBOSE.OFF)

    def setUp(self) -> None:
        ql = self.ql

        ql.os.handle_manager = HandleManager()
        self.handles = ql.os.handle_manager

        # one thread, the main one
        self.manager = ql.os.thread_manager
        self.main = self.manager.threads[0]
        self.manager.threads[:] = [self.main]
        self.manager.cur_thread = self.main

        self.main.status = THREAD_STATUS.RUNNING
        self.main.exit_status = STATUS_PENDING
        self.main.suspend_count = 0

        self.dispatcher = NtSyscallDispatcher(NtSyscallTable(TABLE), make_backend(ql))

        ql.mem.write(self.SCRATCH, b'\xcc' * 0x400)

    def syscall(self, name: str, *args: int, stack: tuple[int, ...] = ()) -> int:
        regs = self.ql.arch.regs
        regs.eax = NUMBER[name]

        for reg, value in zip(('r10', 'rdx', 'r8', 'r9'), args):
            regs.write(reg, value)

        regs.rsp = self.STACK_AT

        for i, value in enumerate(stack):
            self.ql.mem.write_ptr(self.STACK_AT + 0x28 + i * 8, value)

        self.dispatcher(self.ql)

        return regs.eax

    def add_thread(self) -> tuple[QlWindowsThread, int]:
        thread = QlWindowsThread(self.ql)
        self.manager.append(thread)

        handle = Handle(obj=thread)
        self.handles.append(handle)

        return thread, handle.id

    def read(self, address: int, size: int = 8) -> int:
        return self.ql.mem.read_ptr(address, size)

    # NtGetNextThread

    def next_thread(self, last: int = 0, flags: int = 0) -> int:
        return self.syscall('NtGetNextThread', CURRENT_PROCESS, last, 0x1000, 0, stack=(flags, self.HANDLE))

    def test_threads_are_enumerated_in_creation_order_and_the_handles_are_new(self):
        second, _ = self.add_thread()

        self.assertEqual(self.next_thread(), STATUS_SUCCESS)
        first_handle = self.read(self.HANDLE)

        self.assertIs(self.handles.get(first_handle).obj, self.main)
        self.assertEqual(self.handles.get(first_handle).permissions, 0x1000)

        self.assertEqual(self.next_thread(first_handle), STATUS_SUCCESS)
        self.assertIs(self.handles.get(self.read(self.HANDLE)).obj, second)

        self.assertEqual(self.next_thread(self.read(self.HANDLE)), STATUS_NO_MORE_ENTRIES)

    def test_threads_can_be_enumerated_backwards(self):
        second, _ = self.add_thread()

        self.assertEqual(self.next_thread(flags=ntthread.THREAD_GET_NEXT_FLAG_PREVIOUS_THREAD), STATUS_SUCCESS)
        self.assertIs(self.handles.get(self.read(self.HANDLE)).obj, second)

        self.assertEqual(self.next_thread(self.read(self.HANDLE), flags=ntthread.THREAD_GET_NEXT_FLAG_PREVIOUS_THREAD), STATUS_SUCCESS)
        self.assertIs(self.handles.get(self.read(self.HANDLE)).obj, self.main)

    def test_threads_that_have_ended_are_not_enumerated(self):
        second, handle = self.add_thread()
        second.stop()

        self.assertEqual(self.next_thread(), STATUS_SUCCESS)
        self.assertEqual(self.next_thread(self.read(self.HANDLE)), STATUS_NO_MORE_ENTRIES)

        # nor does the thread after one that has ended exist
        self.assertEqual(self.next_thread(handle), STATUS_NO_MORE_ENTRIES)

    def test_enumeration_is_validated(self):
        self.assertEqual(self.syscall('NtGetNextThread', 0x4321, 0, 0, 0, stack=(0, self.HANDLE)), STATUS_INVALID_HANDLE)
        self.assertEqual(self.next_thread(0x4321), STATUS_INVALID_HANDLE)

        event = Handle(obj=ntsync.NtEvent(0, False))
        self.handles.append(event)

        self.assertEqual(self.next_thread(event.id), STATUS_OBJECT_TYPE_MISMATCH)

    # NtQueryInformationThread

    def query(self, thread: int, info_class: int, length: int) -> int:
        return self.syscall('NtQueryInformationThread', thread, info_class, self.OUT, length, stack=(self.PREVIOUS,))

    def test_basic_information_agrees_with_the_teb_and_the_client_id(self):
        self.assertEqual(self.query(CURRENT_THREAD, ntthread.THREAD_BASIC_INFORMATION, 0x30), STATUS_SUCCESS)
        self.assertEqual(self.read(self.PREVIOUS, 4), 0x30)

        exit_status, teb, process, thread, affinity, priority, base_priority = struct.unpack('<I4xQQQQii', bytes(self.ql.mem.read(self.OUT, 0x30)))

        self.assertEqual(exit_status, STATUS_PENDING)
        self.assertEqual(teb, self.ql.loader.TEB.TebAddress)
        self.assertEqual(self.read(teb + 0x30), teb)
        self.assertEqual((process, thread), (self.ql.os.profile.getint('KERNEL', 'pid'), self.main.id))
        self.assertEqual(affinity, (1 << self.ql.os.profile.getint('HARDWARE', 'number_processors')) - 1)

        # every way to name the current thread gives the same
        self.assertEqual(self.query(0, ntthread.THREAD_BASIC_INFORMATION, 0x30), STATUS_SUCCESS)
        self.assertEqual(struct.unpack('<I4xQQQ', bytes(self.ql.mem.read(self.OUT, 0x20)))[1:], (teb, process, thread))

    def test_the_teb_of_a_thread_that_has_its_own_is_reported(self):
        other, handle = self.add_thread()
        other.teb = 0x12340000

        self.assertEqual(self.query(handle, ntthread.THREAD_BASIC_INFORMATION, 0x30), STATUS_SUCCESS)

        self.assertEqual(self.read(self.OUT + 8), 0x12340000)
        self.assertEqual(self.read(self.OUT + 0x18), other.id)

    def test_the_exit_status_is_known_once_the_thread_has_ended(self):
        other, handle = self.add_thread()

        self.assertEqual(self.syscall('NtTerminateThread', handle, 0xc0000005), STATUS_SUCCESS)

        self.assertEqual(self.query(handle, ntthread.THREAD_BASIC_INFORMATION, 0x30), STATUS_SUCCESS)
        self.assertEqual(self.read(self.OUT, 4), 0xc0000005)

    def test_the_last_thread_knows_it_is(self):
        other, handle = self.add_thread()

        self.assertEqual(self.query(CURRENT_THREAD, ntthread.THREAD_AM_I_LAST_THREAD, 4), STATUS_SUCCESS)
        self.assertEqual(self.read(self.OUT, 4), 0)

        other.stop()

        self.assertEqual(self.query(CURRENT_THREAD, ntthread.THREAD_AM_I_LAST_THREAD, 4), STATUS_SUCCESS)
        self.assertEqual(self.read(self.OUT, 4), 1)

    def test_thread_information_is_validated(self):
        _, handle = self.add_thread()

        self.assertEqual(self.query(0x4321, ntthread.THREAD_BASIC_INFORMATION, 0x30), STATUS_INVALID_HANDLE)
        self.assertEqual(self.query(handle, ntthread.THREAD_BASIC_INFORMATION, 0x20), STATUS_INFO_LENGTH_MISMATCH)
        self.assertEqual(self.read(self.PREVIOUS, 4), 0x30)
        self.assertEqual(self.query(handle, 0x7f, 0x30), STATUS_INVALID_INFO_CLASS)

    # suspending and resuming

    def test_suspend_and_resume_count(self):
        other, handle = self.add_thread()

        for previous in range(3):
            self.assertEqual(self.syscall('NtSuspendThread', handle, self.PREVIOUS), STATUS_SUCCESS)
            self.assertEqual(self.read(self.PREVIOUS, 4), previous)

        self.assertEqual(other.suspend_count, 3)
        self.assertFalse(other.is_runnable())

        self.assertEqual(self.query(handle, ntthread.THREAD_SUSPEND_COUNT, 4), STATUS_SUCCESS)
        self.assertEqual(self.read(self.OUT, 4), 3)

        for previous in (3, 2, 1, 0):
            self.assertEqual(self.syscall('NtResumeThread', handle, self.PREVIOUS), STATUS_SUCCESS)
            self.assertEqual(self.read(self.PREVIOUS, 4), previous)

        self.assertEqual(other.suspend_count, 0)
        self.assertTrue(other.is_runnable())

    def test_suspending_has_a_limit_and_needs_a_thread_that_runs(self):
        other, handle = self.add_thread()
        other.suspend_count = ntthread.MAXIMUM_SUSPEND_COUNT

        self.assertEqual(self.syscall('NtSuspendThread', handle, 0), STATUS_SUSPEND_COUNT_EXCEEDED)

        other.stop()

        self.assertEqual(self.syscall('NtSuspendThread', handle, 0), STATUS_THREAD_IS_TERMINATING)
        self.assertEqual(self.syscall('NtSuspendThread', 0x4321, 0), STATUS_INVALID_HANDLE)
        self.assertEqual(self.syscall('NtResumeThread', 0x4321, 0), STATUS_INVALID_HANDLE)

    # NtTerminateThread

    def test_a_thread_that_ended_cannot_be_terminated_again(self):
        other, handle = self.add_thread()

        self.assertEqual(self.syscall('NtTerminateThread', handle, 1), STATUS_SUCCESS)
        self.assertTrue(other.is_stop())
        self.assertEqual(other.exit_status, 1)

        self.assertEqual(self.syscall('NtTerminateThread', handle, 2), STATUS_THREAD_IS_TERMINATING)
        self.assertEqual(other.exit_status, 1)

    def test_terminating_no_process_ends_the_other_threads_and_not_the_caller(self):
        first, _ = self.add_thread()
        second, _ = self.add_thread()

        self.assertEqual(self.syscall('NtTerminateProcess', 0, 3), STATUS_SUCCESS)

        self.assertTrue(first.is_stop() and second.is_stop())
        self.assertEqual((first.exit_status, second.exit_status), (3, 3))
        self.assertFalse(self.main.is_stop())

    def test_yielding_with_no_other_thread_performs_no_yield(self):
        self.assertEqual(self.syscall('NtYieldExecution'), STATUS_NO_YIELD_PERFORMED)

        # a thread that waits, or is suspended, is no one to yield to
        other, _ = self.add_thread()
        other.suspend_count = 1

        self.assertEqual(self.syscall('NtYieldExecution'), STATUS_NO_YIELD_PERFORMED)

    def test_only_the_current_process_can_be_terminated(self):
        self.assertEqual(self.syscall('NtTerminateProcess', 0x4321, 1), STATUS_INVALID_HANDLE)

    def test_terminating_a_thread_abandons_its_mutants_and_ends_its_wait(self):
        other, handle = self.add_thread()

        mutant = ntsync.NtMutant()
        mutant.acquire(other)

        other.wait = ntsync.NtWait([ntsync.NtEvent(0, False)], False, None)

        self.assertEqual(self.syscall('NtTerminateThread', handle, 0), STATUS_SUCCESS)

        self.assertTrue(mutant.abandoned)
        self.assertIsNone(mutant.owner)
        self.assertIsNone(other.wait)

    # NtCreateThreadEx

    def create(self, flags: int = 0, attributes: int = 0, process: int = CURRENT_PROCESS) -> int:
        return self.syscall('NtCreateThreadEx', self.HANDLE, 0x1fffff, 0, process, stack=(0x401000, 0x5a5a, flags, 0, 0x2000, 0x3000, attributes))

    def test_a_thread_is_created_started_at_the_function_and_registered(self):
        self.assertEqual(self.create(), STATUS_SUCCESS)

        thread = self.manager.threads[-1]
        handle = self.handles.get(self.read(self.HANDLE))

        self.assertIs(handle.obj, thread)
        self.assertEqual(handle.permissions, 0x1fffff)

        # the function, its argument, and the larger of the two stack sizes (the heap block ends with the stack)
        self.assertEqual((thread.saved_context['rip'], thread.saved_context['rcx']), (0x401000, 0x5a5a))
        self.assertEqual(thread.suspend_count, 0)
        self.assertTrue(thread.is_runnable())

    def test_a_thread_created_suspended_does_not_run(self):
        self.assertEqual(self.create(ntthread.THREAD_CREATE_FLAGS_CREATE_SUSPENDED), STATUS_SUCCESS)

        thread = self.manager.threads[-1]

        self.assertEqual(thread.suspend_count, 1)
        self.assertFalse(thread.is_runnable())

        self.assertEqual(self.syscall('NtResumeThread', self.read(self.HANDLE), self.PREVIOUS), STATUS_SUCCESS)
        self.assertEqual(self.read(self.PREVIOUS, 4), 1)
        self.assertTrue(thread.is_runnable())

    def test_the_attribute_list_gets_the_client_id_and_the_teb(self):
        client_id, teb = self.SCRATCH + 0x200, self.SCRATCH + 0x220
        returned = self.SCRATCH + 0x240

        self.ql.mem.write(self.SCRATCH + 0x300, struct.pack('<Q', 8 + 3 * 0x20))
        self.ql.mem.write(self.SCRATCH + 0x308, struct.pack('<QQQQ', ntthread.PS_ATTRIBUTE_CLIENT_ID, 16, client_id, returned))
        self.ql.mem.write(self.SCRATCH + 0x328, struct.pack('<QQQQ', ntthread.PS_ATTRIBUTE_TEB_ADDRESS, 8, teb, 0))

        # something that is not asked for is left alone
        self.ql.mem.write(self.SCRATCH + 0x348, struct.pack('<QQQQ', 0x20005, 8, self.SCRATCH + 0x260, 0))
        self.ql.mem.write(self.SCRATCH + 0x260, b'\x77' * 8)

        self.assertEqual(self.create(attributes=self.SCRATCH + 0x300), STATUS_SUCCESS)

        thread = self.manager.threads[-1]

        self.assertEqual((self.read(client_id), self.read(client_id + 8)), (self.ql.os.profile.getint('KERNEL', 'pid'), thread.id))
        self.assertEqual(self.read(returned), 16)
        self.assertEqual(self.read(teb), self.ql.loader.TEB.TebAddress)
        self.assertEqual(self.read(self.SCRATCH + 0x260), 0x7777777777777777)

    def test_a_list_of_attributes_that_claims_to_be_huge_is_read_only_so_far(self):
        # the first entry is for the client id, which is all that is read of a list that says it has 2**59 of them
        self.ql.mem.write(self.SCRATCH + 0x300, struct.pack('<Q', 0xffffffffffffff00))
        self.ql.mem.write(self.SCRATCH + 0x308, struct.pack('<QQQQ', ntthread.PS_ATTRIBUTE_CLIENT_ID, 16, self.SCRATCH + 0x200, 0))

        self.assertEqual(self.create(attributes=self.SCRATCH + 0x300), STATUS_SUCCESS)
        self.assertEqual(self.read(self.SCRATCH + 0x208), self.manager.threads[-1].id)

    def test_a_thread_that_cannot_be_given_a_stack_is_not_created(self):
        def refuse(start: int, argument: int, stack_size: int):
            raise QlOutOfMemory('no room')

        backend = PythonBackend()
        ntthread.register(backend, refuse)
        self.dispatcher = NtSyscallDispatcher(NtSyscallTable(TABLE), backend)

        self.assertEqual(self.create(), STATUS_NO_MEMORY)
        self.assertEqual(len(self.manager.threads), 1)

    def test_threads_of_other_processes_cannot_be_created(self):
        self.assertEqual(self.create(process=0x4321), STATUS_INVALID_HANDLE)

        self.assertEqual(len(self.manager.threads), 1)


class At:
    """The address of a variable of the guest"""

    def __init__(self, offset: int) -> None:
        self.offset = offset


class Val:
    """The value of a variable of the guest"""

    def __init__(self, offset: int) -> None:
        self.offset = offset


WORKER = object()


class NtThreadGuestTest(unittest.TestCase):
    """Threads that run guest code, and wait for each other"""

    ROOTFS = "../examples/rootfs/x8664_windows"

    # the variables of the guest, at these offsets of its data; r15 holds the address of the data in every thread
    DATA = 0x140000800

    EVENT_A, EVENT_B, THREAD, MUTANT, REQUEST, SHARED, BEFORE, RESULT, RESULT2, LAST, TIMEOUT, PREVIOUS, MAIN = range(0, 0x68, 8)

    @classmethod
    def setUpClass(cls) -> None:
        # shellcode is assembled for the address it is loaded at, which is the entry point of the process
        cls.entry = Qiling(code=b'\x90', rootfs=cls.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF).loader.entry_point

    @staticmethod
    def sys(name: str, *args) -> str:
        """The assembly of an NT syscall, as a stub of ntdll does it: the arguments are numbers, At and Val of variables, or
        the worker. The status is left in rax."""

        lines = []

        def load(register: str, value) -> None:
            if value is WORKER:
                lines.append(f'lea {register}, [rip + worker]')
            elif isinstance(value, At):
                lines.append(f'lea {register}, [r15 + {value.offset:#x}]')
            elif isinstance(value, Val):
                lines.append(f'mov {register}, [r15 + {value.offset:#x}]')
            else:
                lines.append(f'mov {register}, {value:#x}')

        for i, value in enumerate(args[4:]):
            load('rax', value)
            lines.append(f'mov [rsp + {0x28 + i * 8:#x}], rax')

        for register, value in zip(('r10', 'rdx', 'r8', 'r9'), args):
            load(register, value)

        lines.append(f'mov eax, {NUMBER[name]:#x}')
        lines.append('syscall')

        return '\n'.join(lines)

    def store(self, offset: int) -> str:
        return f'mov [r15 + {offset:#x}], rax'

    def run_guest(self, main: str, worker: str = '') -> Qiling:
        """Run `main` as the main thread. `worker` is the code of a thread that main may start, with `WORKER` as its address."""

        asm = f'''
            mov r15, {self.DATA:#x}
            sub rsp, 0x80
            {main}
            {self.sys('NtTerminateThread', 0, 0)}
        worker:
            mov r15, {self.DATA:#x}
            sub rsp, 0x80
            {worker}
            {self.sys('NtTerminateThread', 0, 7)}
        '''

        encoding, _ = Ks(KS_ARCH_X86, KS_MODE_64).asm(asm, self.entry)

        ql = Qiling(code=bytes(encoding), rootfs=self.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)
        ql.os.enable_nt_syscalls(NtSyscallTable(TABLE), make_backend(ql))

        ql.mem.write(self.DATA, b'\x00' * 0x100)

        ql.run(timeout=20_000_000)

        return ql

    def var(self, ql: Qiling, offset: int, size: int = 8) -> int:
        return ql.mem.read_ptr(self.DATA + offset, size)

    def create_worker(self, flags: int = 0) -> str:
        return self.sys('NtCreateThreadEx', At(self.THREAD), 0x1fffff, 0, CURRENT_PROCESS, WORKER, 0, flags, 0, 0x4000, 0x4000, 0)

    def create_event(self, variable: int, kind: int = 1) -> str:
        return self.sys('NtCreateEvent', At(variable), 0x1f0003, 0, kind, 0)

    def test_two_threads_hand_a_request_and_an_answer_over_with_events(self):
        # the worker waits for the request, which main makes only after it has started the worker, and answers with request + 1;
        # main waits for the answer. neither can read what it needs before the other has written it
        ql = self.run_guest(f'''
            {self.create_event(self.EVENT_A)}
            {self.create_event(self.EVENT_B)}
            {self.create_worker()}
            mov qword ptr [r15 + {self.REQUEST:#x}], 0x2222
            {self.sys('NtSetEvent', Val(self.EVENT_A), 0)}
            {self.sys('NtWaitForSingleObject', Val(self.EVENT_B), 0, 0)}
            {self.store(self.LAST)}
            mov rax, [r15 + {self.SHARED:#x}]
            {self.store(self.RESULT)}
        ''', f'''
            {self.sys('NtWaitForSingleObject', Val(self.EVENT_A), 0, 0)}
            mov rax, [r15 + {self.REQUEST:#x}]
            add rax, 1
            {self.store(self.SHARED)}
            {self.sys('NtSetEvent', Val(self.EVENT_B), 0)}
        ''')

        self.assertEqual(self.var(ql, self.RESULT), 0x2223)
        self.assertEqual(self.var(ql, self.LAST), STATUS_SUCCESS)

        main, worker = ql.os.thread_manager.threads
        self.assertTrue(main.is_stop() and worker.is_stop())
        self.assertEqual((main.exit_status, worker.exit_status), (0, 7))

    def test_a_wait_that_nothing_satisfies_times_out_without_waiting_for_real(self):
        ql = self.run_guest(f'''
            {self.create_event(self.EVENT_A)}
            mov rax, {(1 << 64) - 3600 * 10_000_000:#x}
            mov [r15 + {self.TIMEOUT:#x}], rax
            {self.sys('NtWaitForSingleObject', Val(self.EVENT_A), 0, At(self.TIMEOUT))}
            {self.store(self.RESULT)}
            mov qword ptr [r15 + {self.LAST:#x}], 1
        ''')

        self.assertEqual(self.var(ql, self.RESULT), STATUS_TIMEOUT)
        self.assertEqual(self.var(ql, self.LAST), 1)

    def test_when_every_thread_waits_forever_the_emulation_stops(self):
        ql = self.run_guest(f'''
            {self.create_event(self.EVENT_A)}
            {self.sys('NtWaitForSingleObject', Val(self.EVENT_A), 0, 0)}
            mov qword ptr [r15 + {self.LAST:#x}], 1
        ''')

        self.assertEqual(self.var(ql, self.LAST), 0)

    def test_a_thread_that_sleeps_lets_the_others_run(self):
        # the sleep is long, to be over only when nothing else can run: the clock goes forward then
        ql = self.run_guest(f'''
            {self.create_worker()}
            mov rax, {(1 << 64) - 3600 * 10_000_000:#x}
            mov [r15 + {self.TIMEOUT:#x}], rax
            {self.sys('NtDelayExecution', 0, At(self.TIMEOUT))}
            {self.store(self.RESULT)}
            mov rax, [r15 + {self.SHARED:#x}]
            {self.store(self.RESULT2)}
        ''', f'''
            mov qword ptr [r15 + {self.SHARED:#x}], 5
        ''')

        self.assertEqual((self.var(ql, self.RESULT), self.var(ql, self.RESULT2)), (STATUS_SUCCESS, 5))

    def test_a_mutant_of_a_thread_that_ended_is_abandoned(self):
        ql = self.run_guest(f'''
            {self.sys('NtCreateMutant', At(self.MUTANT), 0x1f0001, 0, 0)}
            {self.create_worker()}
            {self.sys('NtWaitForSingleObject', Val(self.THREAD), 0, 0)}
            {self.store(self.RESULT)}
            {self.sys('NtWaitForSingleObject', Val(self.MUTANT), 0, 0)}
            {self.store(self.RESULT2)}
        ''', f'''
            {self.sys('NtWaitForSingleObject', Val(self.MUTANT), 0, 0)}
        ''')

        self.assertEqual((self.var(ql, self.RESULT), self.var(ql, self.RESULT2)), (STATUS_SUCCESS, STATUS_ABANDONED_WAIT_0))

    def test_a_thread_created_suspended_runs_only_once_it_is_resumed(self):
        ql = self.run_guest(f'''
            {self.create_worker(ntthread.THREAD_CREATE_FLAGS_CREATE_SUSPENDED)}
            {chr(10).join(['nop'] * 40)}
            mov rax, [r15 + {self.SHARED:#x}]
            {self.store(self.BEFORE)}
            {self.sys('NtResumeThread', Val(self.THREAD), At(self.PREVIOUS))}
            {self.sys('NtWaitForSingleObject', Val(self.THREAD), 0, 0)}
            mov rax, [r15 + {self.SHARED:#x}]
            {self.store(self.RESULT)}
        ''', f'''
            mov qword ptr [r15 + {self.SHARED:#x}], 0x42
        ''')

        self.assertEqual(self.var(ql, self.BEFORE), 0)
        self.assertEqual(self.var(ql, self.PREVIOUS, 4), 1)
        self.assertEqual(self.var(ql, self.RESULT), 0x42)

    def test_yielding_lets_the_other_threads_run_and_the_caller_goes_on(self):
        ql = self.run_guest(f'''
            {self.create_worker()}
            {self.sys('NtYieldExecution')}
            {self.store(self.RESULT)}
            {self.sys('NtWaitForSingleObject', Val(self.THREAD), 0, 0)}
            mov rax, [r15 + {self.SHARED:#x}]
            {self.store(self.RESULT2)}
        ''', f'''
            mov qword ptr [r15 + {self.SHARED:#x}], 6
        ''')

        # the yield ends with success (the caller was switched away from), and the worker has run by the time it ended
        self.assertEqual((self.var(ql, self.RESULT), self.var(ql, self.RESULT2)), (STATUS_SUCCESS, 6))

    def test_terminating_the_process_stops_everything_with_its_exit_status(self):
        ql = self.run_guest(f'''
            {self.create_worker()}
            {self.sys('NtTerminateProcess', CURRENT_PROCESS, 0x2a)}
            mov qword ptr [r15 + {self.LAST:#x}], 1
        ''', f'''
            {self.sys('NtTerminateProcess', CURRENT_PROCESS, 0x2a)}
        ''')

        self.assertEqual(ql.os.exit_code, 0x2a)
        self.assertEqual(self.var(ql, self.LAST), 0)

    def test_a_thread_that_suspends_itself_goes_on_once_it_is_resumed(self):
        ql = self.run_guest(f'''
            {self.sys('NtGetNextThread', CURRENT_PROCESS, 0, 0x1fffff, 0, 0, At(self.MAIN))}
            {self.create_worker()}
            {self.sys('NtSuspendThread', CURRENT_THREAD, 0)}
            {self.store(self.RESULT)}
            mov rax, [r15 + {self.SHARED:#x}]
            {self.store(self.RESULT2)}
        ''', f'''
            mov qword ptr [r15 + {self.SHARED:#x}], 9
            {self.sys('NtResumeThread', Val(self.MAIN), 0)}
        ''')

        self.assertEqual((self.var(ql, self.RESULT), self.var(ql, self.RESULT2)), (STATUS_SUCCESS, 9))


if __name__ == "__main__":
    unittest.main()
