#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import sys
import unittest

sys.path.append("..")

from keystone import Ks, KS_ARCH_X86, KS_MODE_64

from qiling import Qiling
from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
from qiling.exception import QlErrorArch, QlErrorBase
from qiling.os.windows.const import STATUS_INVALID_HANDLE
from qiling.os.windows.ntsyscall import STATUS_NOT_IMPLEMENTED, NtSyscallTable
from qiling.os.windows.wine_startup import nt_continue

NTCLOSE = 0x16

# issue an NT syscall the way a Windows x64 syscall stub does: the first four arguments in r10,
# rdx, r8 and r9, the fifth and sixth on the stack past the return address and shadow space
SYSCALL_STUB = f'''
    sub rsp, 0x38
    mov rax, 0x5555
    mov [rsp + 0x28], rax
    mov rax, 0x6666
    mov [rsp + 0x30], rax
    mov r10, 0x1111
    mov rdx, 0x2222
    mov r8,  0x3333
    mov r9,  0x4444
    mov eax, {NTCLOSE:#x}
    syscall
    add rsp, 0x38
'''


def assemble(asm: str) -> bytes:
    encoding, _ = Ks(KS_ARCH_X86, KS_MODE_64).asm(asm)

    return bytes(encoding)


class NtSyscallGuestTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"

    def setUp(self) -> None:
        self.ql = Qiling(code=assemble(SYSCALL_STUB), rootfs=self.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)

    def test_guest_syscall_reaches_the_handler_and_gets_its_status(self):
        seen = []

        dispatcher = self.ql.os.enable_nt_syscalls(NtSyscallTable({NTCLOSE: 'NtClose'}))

        @dispatcher.backend.register('NtClose')
        def handler(ql, args):
            seen.extend(args[i] for i in range(6))
            return STATUS_INVALID_HANDLE

        self.ql.run()

        self.assertEqual(seen, [0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666])
        self.assertEqual(self.ql.arch.regs.eax, STATUS_INVALID_HANDLE)

    def test_guest_syscall_without_a_handler_gets_not_implemented(self):
        self.ql.os.enable_nt_syscalls(NtSyscallTable({NTCLOSE: 'NtClose'}))

        self.ql.run()

        self.assertEqual(self.ql.arch.regs.eax, STATUS_NOT_IMPLEMENTED)

    def test_enabling_twice_is_rejected(self):
        self.ql.os.enable_nt_syscalls(NtSyscallTable({}))

        with self.assertRaises(QlErrorBase):
            self.ql.os.enable_nt_syscalls(NtSyscallTable({}))


class NtContinueGuestTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"

    NTCONTINUE = 0x43

    def test_nt_continue_resumes_at_the_context_rip(self):
        probe = Qiling(code=b'\x90', rootfs=self.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)
        entry = probe.loader.entry_point
        context = entry + 0x800

        # the instruction after the syscall must be skipped: the context continues at 'target'
        asm = f'''
            mov r10, {context:#x}
            mov eax, {self.NTCONTINUE:#x}
            syscall
            mov rbx, 0xbad
        target:
            mov rcx, 0x600d
        '''

        encoding, _ = Ks(KS_ARCH_X86, KS_MODE_64).asm(asm, entry)
        target = entry + len(bytes(Ks(KS_ARCH_X86, KS_MODE_64).asm(asm.split('target:')[0], entry)[0]))

        ql = Qiling(code=bytes(encoding), rootfs=self.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)

        dispatcher = ql.os.enable_nt_syscalls(NtSyscallTable({self.NTCONTINUE: 'NtContinue'}))
        dispatcher.backend.register('NtContinue')(nt_continue)

        # a CONTEXT with rbx = 0x1234, rsp as it is now and rip at 'target'
        data = bytearray(0x4d0)
        data[0x44:0x48] = (0x246).to_bytes(4, 'little')
        data[0x90:0x98] = (0x1234).to_bytes(8, 'little')
        data[0x98:0xa0] = ql.arch.regs.rsp.to_bytes(8, 'little')
        data[0xf8:0x100] = target.to_bytes(8, 'little')
        ql.mem.write(context, bytes(data))

        ql.run()

        self.assertEqual(ql.arch.regs.rbx, 0x1234)
        self.assertEqual(ql.arch.regs.rcx, 0x600d)


class NtSyscallX86Test(unittest.TestCase):
    def test_x86_guests_are_rejected(self):
        ql = Qiling(code=b'\x90', rootfs="../examples/rootfs/x86_windows", archtype=QL_ARCH.X86, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)

        with self.assertRaises(QlErrorArch):
            ql.os.enable_nt_syscalls(NtSyscallTable({}))


if __name__ == "__main__":
    unittest.main()
