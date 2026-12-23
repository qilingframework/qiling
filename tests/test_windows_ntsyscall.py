#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import sys
import unittest

sys.path.append("..")

from qiling import Qiling
from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
from qiling.os.windows.const import STATUS_SUCCESS, STATUS_INVALID_HANDLE
from qiling.os.windows.ntsyscall import (
    STATUS_NOT_IMPLEMENTED,
    NtSyscallDispatcher,
    NtSyscallTable,
    PythonBackend,
    Wide
)

NOPSLED = b'\x90' * 8

NTCLOSE = 0x16
NTALLOCATE = 0x18

TABLE = {
    NTCLOSE    : 'NtClose',
    NTALLOCATE : 'NtAllocateVirtualMemory'
}


class NtSyscallTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_linux"

    STACK = 0x200000

    def setUp(self) -> None:
        # a real x86-64 emulator gives us genuine registers and memory; the syscall seam does
        # not depend on the guest os, so the lightest rootfs available is enough
        self.ql = Qiling(code=NOPSLED, rootfs=self.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.LINUX, verbose=QL_VERBOSE.OFF)
        self.ql.mem.map(self.STACK, 0x1000)

        self.table = NtSyscallTable(TABLE)
        self.backend = PythonBackend()
        self.dispatcher = NtSyscallDispatcher(self.table, self.backend)

    def syscall(self, number: int, *args: int, stack: tuple[int, ...] = ()) -> int:
        """Set up the guest as it would be at a syscall instruction and dispatch it.

        Windows x64 passes the first four arguments in r10, rdx, r8 and r9; the rest are on the
        stack past the return address and the 32 bytes of shadow space.
        """

        regs = self.ql.arch.regs
        regs.eax = number

        for name, value in zip(('r10', 'rdx', 'r8', 'r9'), args):
            regs.write(name, value)

        regs.rsp = self.STACK

        for i, value in enumerate(stack):
            self.ql.mem.write_ptr(self.STACK + 0x28 + i * 8, value)

        self.dispatcher(self.ql)

        return regs.rax

    def test_register_and_stack_arguments_are_decoded(self):
        seen = []

        @self.backend.register('NtAllocateVirtualMemory')
        def handler(ql, args):
            seen.extend(args[i] for i in range(6))
            return STATUS_SUCCESS

        self.syscall(NTALLOCATE, 1, 2, 3, 4, stack=(5, 6))

        self.assertEqual(seen, [1, 2, 3, 4, 5, 6])

    def test_handler_status_is_returned_in_rax(self):
        @self.backend.register('NtClose')
        def handler(ql, args):
            return STATUS_INVALID_HANDLE

        self.assertEqual(self.syscall(NTCLOSE, 0x1234), STATUS_INVALID_HANDLE)

    def test_handler_that_returns_none_keeps_the_registers_it_set(self):
        @self.backend.register('NtClose')
        def handler(ql, args):
            # a syscall that does not return to its caller, such as NtContinue, sets every register
            ql.arch.regs.rax = 0x1122334455667788

        self.assertEqual(self.syscall(NTCLOSE), 0x1122334455667788)

    def test_rip_set_by_a_handler_is_compensated_for_the_syscall_instruction(self):
        # unicorn moves rip past the 2 byte syscall instruction once the hook returns, so a handler
        # that continues somewhere else has to be pulled back by that much to land where it asked
        @self.backend.register('NtClose')
        def handler(ql, args):
            ql.arch.regs.rip = 0x401000

        self.syscall(NTCLOSE)

        self.assertEqual(self.ql.arch.regs.rip, 0x401000 - 2)

    def test_rip_is_compensated_when_a_handler_that_sets_every_register_lands_on_the_same_address(self):
        # a handler that switches to a context saved at this very syscall instruction (another thread that was about to issue
        # it) must not make the instruction be skipped: no status means that the registers are all set, rip included
        @self.backend.register('NtClose')
        def handler(ql, args):
            ql.arch.regs.rip = 0x403000

        self.ql.arch.regs.rip = 0x403000
        self.syscall(NTCLOSE)

        self.assertEqual(self.ql.arch.regs.rip, 0x403000 - 2)

    def test_rip_is_left_alone_when_a_handler_does_not_move_it(self):
        @self.backend.register('NtClose')
        def handler(ql, args):
            return STATUS_SUCCESS

        self.ql.arch.regs.rip = 0x402000
        self.syscall(NTCLOSE)

        self.assertEqual(self.ql.arch.regs.rip, 0x402000)

    def test_a_wide_result_is_the_whole_register_and_a_status_is_cut_to_32_bits(self):
        @self.backend.register('NtClose')
        def handler(ql, args):
            return Wide(0x7ff6_1234_5670)

        self.syscall(NTCLOSE)

        self.assertEqual(self.ql.arch.regs.rax, 0x7ff6_1234_5670)

        @self.backend.register('NtClose')
        def narrow(ql, args):
            return 0x1_c000_0008

        self.syscall(NTCLOSE)

        self.assertEqual(self.ql.arch.regs.rax, 0xc0000008)

    def test_the_trace_logs_the_call_and_its_status_and_is_off_by_default(self):
        @self.backend.register('NtClose')
        def handler(ql, args):
            return STATUS_INVALID_HANDLE

        with self.assertNoLogs(self.ql.log, level='INFO'):
            self.syscall(NTCLOSE, 0x1234)

        self.dispatcher.trace = True

        with self.assertLogs(self.ql.log, level='INFO') as logs:
            self.syscall(NTCLOSE, 0x1234, 0x5)

        self.assertEqual(len(logs.output), 2)
        self.assertIn('NtClose', logs.output[0])
        self.assertIn('(0x1234, 0x5, 0x', logs.output[0])
        self.assertIn('-> 0xc0000008', logs.output[1])

    def test_handler_receives_the_emulator(self):
        received = []

        @self.backend.register('NtClose')
        def handler(ql, args):
            received.append(ql)
            return STATUS_SUCCESS

        self.syscall(NTCLOSE)

        self.assertEqual(received, [self.ql])

    def test_unimplemented_syscall_is_reported_by_name(self):
        with self.assertLogs(self.ql.log, level='WARNING') as logs:
            status = self.syscall(NTCLOSE)

        self.assertEqual(status, STATUS_NOT_IMPLEMENTED)
        self.assertIn('NtClose', '\n'.join(logs.output))

    def test_unknown_syscall_number_is_reported_by_number(self):
        with self.assertLogs(self.ql.log, level='WARNING') as logs:
            status = self.syscall(0x7fff)

        self.assertEqual(status, STATUS_NOT_IMPLEMENTED)
        self.assertIn('0x7fff', '\n'.join(logs.output))

    def test_backend_can_be_swapped_without_touching_the_dispatcher(self):
        class Fixed:
            def __init__(self, status: int) -> None:
                self.status = status
                self.calls = []

            def dispatch(self, ql, number, name, args) -> int:
                self.calls.append((number, name))
                return self.status

        first, second = Fixed(STATUS_SUCCESS), Fixed(STATUS_INVALID_HANDLE)

        self.dispatcher.backend = first
        self.assertEqual(self.syscall(NTCLOSE), STATUS_SUCCESS)

        self.dispatcher.backend = second
        self.assertEqual(self.syscall(NTCLOSE), STATUS_INVALID_HANDLE)

        self.assertEqual(first.calls, [(NTCLOSE, 'NtClose')])
        self.assertEqual(second.calls, [(NTCLOSE, 'NtClose')])

    def test_table_maps_numbers_and_names_both_ways(self):
        self.assertEqual(self.table.name(NTCLOSE), 'NtClose')
        self.assertEqual(self.table.number('NtClose'), NTCLOSE)
        self.assertIsNone(self.table.name(0x7fff))
        self.assertIsNone(self.table.number('NtNoSuchCall'))


if __name__ == "__main__":
    unittest.main()
