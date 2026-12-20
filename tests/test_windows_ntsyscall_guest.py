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


class NtSyscallX86Test(unittest.TestCase):
    def test_x86_guests_are_rejected(self):
        ql = Qiling(code=b'\x90', rootfs="../examples/rootfs/x86_windows", archtype=QL_ARCH.X86, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)

        with self.assertRaises(QlErrorArch):
            ql.os.enable_nt_syscalls(NtSyscallTable({}))


if __name__ == "__main__":
    unittest.main()
