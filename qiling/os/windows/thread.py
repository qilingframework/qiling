#!/usr/bin/env python3
# 
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import time

from enum import Enum
from typing import TYPE_CHECKING, Optional, cast

from qiling import Qiling
from qiling.const import QL_ARCH, QL_HOOK_BLOCK
from qiling.os.thread import QlThread
from qiling.os.windows.const import STATUS_PENDING, STATUS_SUCCESS
from qiling.os.windows.ntsyscall import SYSCALL_INSN_SIZE

if TYPE_CHECKING:
    from qiling.os.windows.ntsync import NtMutant, NtWait
    from qiling.os.windows.windows import QlOsWindows

class THREAD_STATUS(Enum):
    READY = 0
    RUNNING = 1
    TERMINATED = 2

class QlWindowsThread(QlThread):
    # static var; thread ids are not zero, which is what no thread has
    ID = 1

    def __init__(self, ql: Qiling, status: THREAD_STATUS = THREAD_STATUS.RUNNING):
        super().__init__(ql)

        self.ql = ql
        self.id =  QlWindowsThread.ID
        QlWindowsThread.ID += 1
        self.status = status
        self.waitforthreads = []
        self.saved_context = {}
        self.tls = {}
        self.tls_index = 0

        # state of the threads that NT syscalls create and control: the address of the TEB, the status the
        # thread ended with, how many times it was suspended, and the wait that blocks it, if any
        self.teb = 0
        self.exit_status = STATUS_PENDING
        self.suspend_count = 0
        self.wait: Optional['NtWait'] = None
        self.wait_result = STATUS_SUCCESS
        self.mutants: list['NtMutant'] = []

    # create a new thread with context
    @classmethod
    def create(cls, ql: Qiling, stack_size: int, func_addr: int, func_params: int, status: THREAD_STATUS) -> 'QlWindowsThread':
        os = cast('QlOsWindows', ql.os)

        thread = cls(ql, status)

        # create new stack
        new_stack = os.heap.alloc(stack_size) + stack_size

        asize = ql.arch.pointersize
        context = ql.arch.regs.save()

        # set return address
        ql.mem.write_ptr(new_stack - asize, os.thread_manager.thread_ret_addr)

        # set parameters
        if ql.arch.type == QL_ARCH.X86:
            ql.mem.write_ptr(new_stack, func_params)
        elif ql.arch.type == QL_ARCH.X8664:
            context["rcx"] = func_params

        # set eip/rip, ebp/rbp, esp/rsp
        if ql.arch.type == QL_ARCH.X86:
            context["eip"] = func_addr
            context["ebp"] = new_stack - asize
            context["esp"] = new_stack - asize

        elif ql.arch.type == QL_ARCH.X8664:
            context["rip"] = func_addr
            context["rbp"] = new_stack - asize
            context["rsp"] = new_stack - asize

        thread.saved_context = context

        return thread

    def suspend(self) -> None:
        self.saved_context = self.ql.arch.regs.save()

    def resume(self) -> None:
        self.ql.arch.regs.restore(self.saved_context)
        self.status = THREAD_STATUS.RUNNING

    def stop(self) -> None:
        self.status = THREAD_STATUS.TERMINATED

    def is_stop(self) -> bool:
        return self.status == THREAD_STATUS.TERMINATED

    def waitfor(self, thread: 'QlWindowsThread') -> None:
        self.waitforthreads.append(thread)

    def has_waitfor(self) -> bool:
        return any(not thread.is_stop() for thread in self.waitforthreads)

    # a thread is something to wait for: it is signaled once it has terminated
    def signaled(self, waiter: 'QlWindowsThread') -> bool:
        return self.is_stop()

    def acquire(self, waiter: 'QlWindowsThread') -> None:
        pass

    def is_runnable(self) -> bool:
        """Whether the scheduler may run the thread; a wait that is over is ended on the way."""

        if self.status != THREAD_STATUS.RUNNING or self.has_waitfor() or self.suspend_count:
            return False

        if self.wait is not None:
            status = self.wait.poll(self)

            if status is None:
                return False

            self.finish_wait(status)

        return True

    def finish_wait(self, status: int) -> None:
        """End the wait of a thread: `status` is the result of its syscall once it runs again."""

        self.wait = None
        self.wait_result = status
        self.saved_context['rax'] = status


# Simple Thread Manager
class QlWindowsThreadManagement:
    TIME_SLICE = 10

    def __init__(self, ql: Qiling, os: 'QlOsWindows', cur_thread: QlWindowsThread):
        self.ql = ql

        # main thread
        self.cur_thread = cur_thread
        self.threads = [self.cur_thread]
        self.icount = 0
        self.clock_skew = 0

        # (deadline on the clock, function) that run when the clock gets there, whichever thread runs
        self.timers: list = []

        # functions that wait a little for what the emulator does not control (a connection to the host) when no thread can run: they say whether something came
        self.idle_hooks: list = []
        self.thread_ret_addr = os.heap.alloc(8)

        # write nop to thread_ret_addr
        ql.mem.write(self.thread_ret_addr, b'\x90' * 8)

        def __thread_scheduler(ql: Qiling, address: int, size: int):
            if ql.arch.regs.arch_pc == self.thread_ret_addr:
                self.cur_thread.stop()
            else:
                self.icount += 1

            switched = self.do_schedule()

            # in case another thread was resumed, all remaining hooks should be skipped to prevent them
            # from running with the new thread's context.

            return QL_HOOK_BLOCK if switched else 0

        ql.hook_code(__thread_scheduler)

    def append(self, thread: QlWindowsThread):
        self.threads.append(thread)

    def now(self) -> int:
        """The time that waits are timed by, in nanoseconds. When every thread is waiting, the clock goes
        forward to the first timeout instead of the emulator sleeping."""

        return time.monotonic_ns() + self.clock_skew

    def add_timer(self, deadline: int, function) -> tuple:
        """Run `function` when the clock reaches `deadline` (nanoseconds, of `now`): what completes a request that has a timeout. Returns what
        `cancel_timer` takes."""

        timer = (deadline, function)
        self.timers.append(timer)

        return timer

    def cancel_timer(self, timer: tuple) -> None:
        if timer in self.timers:
            self.timers.remove(timer)

    def fire_timers(self) -> None:
        """Run the timers whose time has come"""

        now = self.now()

        for timer in [timer for timer in self.timers if timer[0] <= now]:
            if timer in self.timers:
                self.timers.remove(timer)
                timer[1]()

    def __next_runnable(self, include_current: bool) -> Optional[QlWindowsThread]:
        """The thread to run after the current one, in round robin order."""

        count = len(self.threads)
        start = self.threads.index(self.cur_thread)

        for i in range(1, count + (1 if include_current else 0)):
            thread = self.threads[(start + i) % count]

            if thread.is_runnable():
                return thread

        return None

    def wake_waiters(self) -> None:
        """Let the threads whose wait has been satisfied by what just happened go on."""

        for thread in self.threads:
            if thread is not self.cur_thread and thread.wait is not None:
                thread.is_runnable()

    def leave(self, resume_status: int = STATUS_SUCCESS) -> Optional[int]:
        """Called from a syscall of the current thread, which cannot go on right now (it waits, is suspended or
        has terminated): continue with another thread.

        `resume_status` is what the syscall returns to the thread once it runs again, unless a wait ends it
        differently. The result is what the syscall has to return: None when another thread has been switched
        in, as every register belongs to it now; a status when there is nothing else to run and the current
        thread, after all, can go on (its wait timed out).
        """

        cur = self.cur_thread

        self.fire_timers()

        waiting = cur.wait is not None
        runnable = self.__next_runnable(include_current=True)

        # nothing can run, but what is outside the emulator may be about to answer
        if runnable is None and any([hook() for hook in self.idle_hooks]):
            runnable = self.__next_runnable(include_current=True)

        if runnable is None:
            # time goes by, if some thread is only waiting for it
            deadlines = [thread.wait.deadline for thread in self.threads if thread.wait is not None and thread.wait.deadline is not None and thread.status == THREAD_STATUS.RUNNING and not thread.suspend_count]

            deadlines += [timer[0] for timer in self.timers]

            if deadlines:
                self.clock_skew += max(0, min(deadlines) - self.now())
                self.fire_timers()
                runnable = self.__next_runnable(include_current=True)

        if runnable is cur:
            return cur.wait_result if waiting else resume_status

        if runnable is None:
            self.ql.log.error('every thread is blocked, nothing can run any more')
            self.ql.emu_stop()

            return resume_status

        if not cur.is_stop():
            cur.suspend()

            # resume where the syscall instruction was, past it
            cur.saved_context['rip'] += SYSCALL_INSN_SIZE
            cur.saved_context['rax'] = resume_status

        runnable.resume()
        self.cur_thread = runnable

        return None

    def do_schedule(self) -> bool:
        if self.timers:
            self.fire_timers()

        need_schedule = self.cur_thread.is_stop() or (self.icount % QlWindowsThreadManagement.TIME_SLICE) == 0
        switched = False

        if need_schedule:
            # if there is less than one thread, this loop won't run
            next_thread = self.__next_runnable(include_current=False)

            if next_thread is not None:
                if not self.cur_thread.is_stop():
                    self.cur_thread.suspend()

                next_thread.resume()
                self.cur_thread = next_thread

                switched = True

        return switched
