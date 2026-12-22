#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""NT syscall seam.

Real Windows DLLs reach the kernel by issuing NT syscalls. This module is the single place
where those syscalls are answered: a dispatcher decodes the syscall number and arguments from
the guest and hands them to a backend. The in-process `PythonBackend` is the first backend;
any other object that implements `NtSyscallBackend.dispatch` can replace it.

This module only decodes and dispatches. Hooking the guest `syscall` instruction is up to the
caller, which should invoke the dispatcher from its hook.
"""

from typing import Callable, Mapping, Optional, Protocol

from qiling import Qiling
from qiling.os.windows.const import STATUS_NOT_IMPLEMENTED

# the first four arguments are passed in these registers (the syscall instruction clobbers rcx)
ARG_REGS = ('r10', 'rdx', 'r8', 'r9')

# length of the syscall instruction: unicorn moves rip past it once the hook returns
SYSCALL_INSN_SIZE = 2

# stack arguments follow the return address and the 32 bytes of shadow space
STACK_ARGS_OFFSET = 0x28

NtSyscallHandler = Callable[[Qiling, 'NtSyscallArgs'], Optional[int]]


class Wide(int):
    """A syscall result that is the whole 64 bit register (a HANDLE or a pointer), not an NTSTATUS to cut to 32 bits"""


class NtSyscallTable:
    """Bidirectional mapping between syscall numbers and names.

    Syscall numbers are specific to the Windows (or Wine) build whose DLLs are loaded.
    """

    def __init__(self, names: Mapping[int, str]) -> None:
        self._names = dict(names)
        self._numbers = {name: number for number, name in self._names.items()}

    def extend(self, names: Mapping[int, str]) -> None:
        """Add the syscalls of another DLL that issues them (win32u's, whose numbers do not clash with ntdll's)"""

        self._names.update(names)
        self._numbers.update({name: number for number, name in names.items()})

    def name(self, number: int) -> Optional[str]:
        return self._names.get(number)

    def number(self, name: str) -> Optional[int]:
        return self._numbers.get(name)


class NtSyscallArgs:
    """Syscall arguments, read from the guest on demand; `args[0]` is the first argument."""

    def __init__(self, ql: Qiling) -> None:
        self.ql = ql

    def __getitem__(self, index: int) -> int:
        if index < 0:
            raise IndexError(index)

        if index < len(ARG_REGS):
            return self.ql.arch.regs.read(ARG_REGS[index])

        sp = self.ql.arch.regs.arch_sp

        return self.ql.mem.read_ptr(sp + STACK_ARGS_OFFSET + (index - len(ARG_REGS)) * self.ql.arch.pointersize)


class NtSyscallBackend(Protocol):
    def dispatch(self, ql: Qiling, number: int, name: Optional[str], args: NtSyscallArgs) -> Optional[int]:
        """Handle a syscall and return its NTSTATUS, or None if the registers were set in full
        (a syscall that does not return to its caller, like NtContinue)."""


class PythonBackend:
    """Backend that answers syscalls with registered Python handlers."""

    def __init__(self) -> None:
        self._handlers: dict[str, NtSyscallHandler] = {}

    def register(self, name: str) -> Callable[[NtSyscallHandler], NtSyscallHandler]:
        def decorator(handler: NtSyscallHandler) -> NtSyscallHandler:
            self._handlers[name] = handler

            return handler

        return decorator

    def dispatch(self, ql: Qiling, number: int, name: Optional[str], args: NtSyscallArgs) -> Optional[int]:
        handler = self._handlers.get(name) if name is not None else None

        if handler is None:
            ql.log.warning(f'NT syscall {name or "<unknown>"} ({number:#x}) is not implemented')

            return STATUS_NOT_IMPLEMENTED

        return handler(ql, args)


class NtSyscallDispatcher:
    """Decode a guest NT syscall, hand it to the backend and return the status in rax."""

    def __init__(self, table: NtSyscallTable, backend: NtSyscallBackend) -> None:
        self.table = table
        self.backend = backend

        # log every syscall with its name, its first four arguments and its status
        self.trace = False

    def __call__(self, ql: Qiling) -> None:
        number = ql.arch.regs.eax
        name = self.table.name(number)

        rip = ql.arch.regs.rip

        args = NtSyscallArgs(ql)

        if self.trace:
            arguments = ', '.join(f'{args[i]:#x}' for i in range(len(ARG_REGS)))
            ql.log.info(f'NT syscall {name or "<unknown>"} ({number:#x}) ({arguments})')

        status = self.backend.dispatch(ql, number, name, args)

        if self.trace:
            ql.log.info(f'NT syscall {name or "<unknown>"} ({number:#x}) -> ' + ('no status' if status is None else f'{status & 0xffffffff:#010x}'))

        # a handler that continues somewhere else sets rip to where it wants to be; make up for
        # unicorn skipping the syscall instruction afterwards. one that has set every register
        # (status None) always does, even if it moved to the very same address
        if status is None or ql.arch.regs.rip != rip:
            ql.arch.regs.rip -= SYSCALL_INSN_SIZE

        if status is not None:
            ql.arch.regs.rax = int(status) & 0xffffffffffffffff if isinstance(status, Wide) else status & 0xffffffff
