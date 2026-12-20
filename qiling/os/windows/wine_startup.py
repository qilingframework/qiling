#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""The unix-side half of Wine's ntdll, for emulation.

Wine's ntdll is split in two: a PE half, which runs in the guest, and a native half (`ntdll.so`)
that implements the NT syscalls and starts the process. Qiling plays the native half. This module
holds the pieces of it that have no dependency on the guest layout.

The unix calls and their numbers are those of Wine 10.0 (dlls/ntdll/unixlib.h).
"""

import ntpath
import struct
import time

from typing import Callable, Mapping, Optional, Union

from qiling import Qiling
from qiling.os.const import POINTER
from qiling.os.windows import ntfile, nthandles, ntinfo, ntlocale, ntmemory, ntregistry, ntsection
from qiling.os.windows.const import MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, STATUS_SUCCESS
from qiling.os.windows.ntsyscall import STATUS_NOT_IMPLEMENTED, NtSyscallArgs, NtSyscallTable, PythonBackend

UNIX_CALL_LOAD_SO_DLL           = 0
UNIX_CALL_UNWIND_BUILTIN_DLL    = 1
UNIX_CALL_DBG_WRITE             = 2
UNIX_CALL_SERVER_CALL           = 3
UNIX_CALL_SERVER_FD_TO_HANDLE   = 4
UNIX_CALL_SERVER_HANDLE_TO_FD   = 5
UNIX_CALL_SPAWNVP               = 6
UNIX_CALL_SYSTEM_TIME_PRECISE   = 7

UNIX_CALL_NAMES = {
    UNIX_CALL_LOAD_SO_DLL         : 'load_so_dll',
    UNIX_CALL_UNWIND_BUILTIN_DLL  : 'unwind_builtin_dll',
    UNIX_CALL_DBG_WRITE           : 'wine_dbg_write',
    UNIX_CALL_SERVER_CALL         : 'wine_server_call',
    UNIX_CALL_SERVER_FD_TO_HANDLE : 'wine_server_fd_to_handle',
    UNIX_CALL_SERVER_HANDLE_TO_FD : 'wine_server_handle_to_fd',
    UNIX_CALL_SPAWNVP             : 'wine_spawnvp',
    UNIX_CALL_SYSTEM_TIME_PRECISE : 'system_time_precise'
}

# 100ns intervals between 1601-01-01 (the Windows epoch) and 1970-01-01
FILETIME_UNIX_EPOCH = 116444736000000000


def _dbg_write(ql: Qiling, params: int) -> int:
    # struct wine_dbg_write_params { const char *str; unsigned int len; }
    str_ptr = ql.mem.read_ptr(params)
    length = ql.mem.read_ptr(params + ql.arch.pointersize, 4)

    text = bytes(ql.mem.read(str_ptr, length)).decode('utf-8', errors='replace')
    ql.log.debug(f'wine: {text.rstrip()}')

    return length


def _system_time_precise(ql: Qiling, params: int) -> int:
    # the parameter is a pointer to a LARGE_INTEGER to fill with the current time
    ql.mem.write_ptr(params, FILETIME_UNIX_EPOCH + time.time_ns() // 100, 8)

    return STATUS_SUCCESS


UNIX_CALLS: dict[int, Callable[[Qiling, int], int]] = {
    UNIX_CALL_DBG_WRITE           : _dbg_write,
    UNIX_CALL_SYSTEM_TIME_PRECISE : _system_time_precise
}


def unix_call(ql: Qiling, code: int, params: int) -> int:
    """Answer a call that Wine's ntdll makes to its unix half.

    Returns the NTSTATUS (or the call specific result, for wine_dbg_write) the guest should get.
    """

    handler = UNIX_CALLS.get(code)

    if handler is None:
        ql.log.warning(f'wine unix call {UNIX_CALL_NAMES.get(code, code)} is not implemented')

        return STATUS_NOT_IMPLEMENTED

    return handler(ql, params)


# offsets of the registers in an x64 CONTEXT, see winnt.h
CONTEXT_EFLAGS = 0x44
CONTEXT_REGISTERS = (
    ('rax', 0x78), ('rcx', 0x80), ('rdx', 0x88), ('rbx', 0x90),
    ('rsp', 0x98), ('rbp', 0xa0), ('rsi', 0xa8), ('rdi', 0xb0),
    ('r8',  0xb8), ('r9',  0xc0), ('r10', 0xc8), ('r11', 0xd0),
    ('r12', 0xd8), ('r13', 0xe0), ('r14', 0xe8), ('r15', 0xf0),
    ('rip', 0xf8)
)


def nt_continue(ql: Qiling, args: NtSyscallArgs) -> Optional[int]:
    """NtContinue(PCONTEXT ContextRecord, BOOLEAN TestAlert): resume execution from a CONTEXT.

    Only the integer registers, rip and eflags are restored; floating point state is not.
    """

    context = args[0]

    for name, offset in CONTEXT_REGISTERS:
        ql.arch.regs.write(name, ql.mem.read_ptr(context + offset, 8))

    ql.arch.regs.eflags = ql.mem.read_ptr(context + CONTEXT_EFLAGS, 4)

    # every register has been set, there is no status to return
    return None


def ntdll_syscall_table(ql: Qiling, exports: Mapping[Union[bytes, int], int]) -> NtSyscallTable:
    """Build the syscall table from the Nt* stubs of a mapped ntdll.

    Each stub starts with `mov r10, rcx; mov eax, <number>`; the numbers belong to that ntdll build.
    """

    names = {}

    for name, address in exports.items():
        if isinstance(name, bytes) and name.startswith(b'Nt'):
            stub = bytes(ql.mem.read(address, 8))

            if stub[:4] == b'\x4c\x8b\xd1\xb8':
                names[int.from_bytes(stub[4:8], 'little')] = name.decode()

    return NtSyscallTable(names)


# x64 CONTEXT, see winnt.h
CONTEXT_SIZE = 0x4d0
CONTEXT_MXCSR = 0x34
CONTEXT_FLAGS = 0x30
CONTEXT_SEGMENTS = (('cs', 0x38, 0x33), ('ds', 0x3a, 0x2b), ('es', 0x3c, 0x2b), ('fs', 0x3e, 0x53), ('gs', 0x40, 0x2b), ('ss', 0x42, 0x2b))

CONTEXT_AMD64_FULL = 0x10000f

# x64 RTL_USER_PROCESS_PARAMETERS, see winternl.h
PARAMS_SIZE = 0x410
PARAMS_FLAGS_NORMALIZED = 1

# offsets of the UNICODE_STRING fields
PARAMS_CURRENT_DIRECTORY = 0x38
PARAMS_DLL_PATH = 0x50
PARAMS_IMAGE_PATH_NAME = 0x60
PARAMS_COMMAND_LINE = 0x70
PARAMS_ENVIRONMENT = 0x80
PARAMS_WINDOW_TITLE = 0xb0
PARAMS_DESKTOP = 0xc0
PARAMS_SHELL_INFO = 0xd0
PARAMS_RUNTIME_INFO = 0xe0
PARAMS_ENVIRONMENT_SIZE = 0x3f0


# offsets in the x64 TEB of what Wine's unix side initializes, see winternl.h
TEB_CLIENT_ID = 0x40
TEB_ACTIVATION_CONTEXT_STACK = 0x290
TEB_ACTIVATION_CONTEXT_STACK_POINTER = 0x2c8
TEB_REAL_CLIENT_ID = 0x7d8
TEB_STATIC_UNICODE_STRING = 0x1258
TEB_STATIC_UNICODE_BUFFER = 0x1268
STATIC_UNICODE_BUFFER_SIZE = 261 * 2


class WineStartup:
    """Start a process through Wine's ntdll, playing the role of Wine's unix half.

    Wine's ntdll is mapped natively by the loader. This class publishes the entry points the unix
    half would provide, builds the process parameters and the initial context, routes syscalls
    and unix calls to the emulator, and sets the process up to start in `LdrInitializeThunk`.

    Every syscall is recorded in `trace`. Until syscall backends exist, the first syscall without
    a handler stops the emulation and is stored in `blocker`.
    """

    def __init__(self, ql: Qiling, loader) -> None:
        self.ql = ql
        self.loader = loader

        # answers the syscalls; register handlers on it
        self.backend = PythonBackend()

        self.trace: list[tuple[int, Optional[str]]] = []
        self.blocker: Optional[tuple[int, Optional[str]]] = None

    def init_teb(self) -> None:
        """Set the TEB fields that ntdll expects its unix half to have initialized"""

        mem = self.ql.mem
        teb = self.loader.TEB.TebAddress

        # the stack of activation contexts is part of the TEB, and starts without frames
        stack = teb + TEB_ACTIVATION_CONTEXT_STACK
        frame_cache = stack + 8

        mem.write_ptr(teb + TEB_ACTIVATION_CONTEXT_STACK_POINTER, stack, 8)
        mem.write_ptr(frame_cache, frame_cache, 8)
        mem.write_ptr(frame_cache + 8, frame_cache, 8)

        # a string with room for its text, for the routines that need a place to put one
        buffer = teb + TEB_STATIC_UNICODE_BUFFER

        mem.write(teb + TEB_STATIC_UNICODE_STRING, struct.pack('<HHIQ', 0, STATIC_UNICODE_BUFFER_SIZE, 0, buffer))

        # the process and the thread, in the same terms as the api emulation answers
        process = self.ql.os.profile.getint('KERNEL', 'pid')
        thread = self.ql.os.thread_manager.cur_thread.id

        for offset in (TEB_CLIENT_ID, TEB_REAL_CLIENT_ID):
            mem.write(teb + offset, struct.pack('<QQ', process, thread))

    def prepare(self) -> int:
        """Set everything up and return the address to start emulating from."""

        ql = self.ql
        ntdll = self.loader.import_address_table['ntdll.dll']

        self.init_teb()

        exe_entry = self.loader.entry_point

        # keep clear of the low addresses, which the guest allocates from, and of null
        stack = self.loader.stack_address
        base = ql.mem.find_free_space(0x2000, minaddr=stack - 0x100000, maxaddr=stack, align=0x1000)
        ql.mem.map(base, 0x2000, info='[wine startup]')

        syscall_stub, unix_call_stub, exit_stub = base, base + 0x10, base + 0x20

        ql.mem.write(syscall_stub, b'\x0f\x05\xc3')     # syscall; ret
        ql.mem.write(unix_call_stub, b'\xc3')           # ret
        ql.mem.write(exit_stub, b'\xf4')                # hlt

        # what Wine's unix half publishes to ntdll
        ql.mem.write_ptr(ntdll[b'__wine_syscall_dispatcher'], syscall_stub)
        ql.mem.write_ptr(ntdll[b'__wine_unix_call_dispatcher'], unix_call_stub)
        ql.mem.write_ptr(ntdll[b'__wine_unixlib_handle'], 1)

        ql.hook_address(self.__on_unix_call, unix_call_stub)
        ql.hook_address(lambda ql: ql.emu_stop(), exit_stub)

        # ntdll frees the parameters it was given once it has copied them, so they need an allocation of their own
        status, params, size = ntmemory.memory_of(ql).allocate(0, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)
        assert status == STATUS_SUCCESS

        self.__build_process_parameters(params, size)
        self.loader.PEB.ProcessParameters = params

        context = base + 0x1000
        self.__build_start_context(context, ntdll[b'RtlUserThreadStart'], exe_entry)

        self.backend.register('NtContinue')(nt_continue)
        nthandles.register(self.backend)
        ntmemory.register(self.backend)
        ntfile.register(self.backend)
        ntsection.register(self.backend)
        ntregistry.register(self.backend)
        ntinfo.register(self.backend)
        ntlocale.register(self.backend)

        ql.os.enable_nt_syscalls(ntdll_syscall_table(ql, ntdll), self.__tracing(self.backend))

        entry = ntdll[b'LdrInitializeThunk']

        # LdrInitializeThunk(CONTEXT *context, ULONG_PTR, ULONG_PTR, ULONG_PTR)
        ql.os.fcall.call_native(entry, ((POINTER, context), (POINTER, 0), (POINTER, 0), (POINTER, 0)), exit_stub)

        return entry

    def __on_unix_call(self, ql: Qiling) -> None:
        # __wine_unix_call_dispatcher(unixlib_handle_t handle, unsigned int code, void *args)
        regs = ql.arch.regs

        regs.rax = unix_call(ql, regs.edx, regs.r8)

    def __tracing(self, backend):
        startup = self

        class Tracing:
            def dispatch(self, ql: Qiling, number: int, name: Optional[str], args: NtSyscallArgs) -> Optional[int]:
                startup.trace.append((number, name))
                ql.log.debug(f'wine syscall {name or "<unknown>"} ({number:#x}) {args[0]:#x} {args[1]:#x} {args[2]:#x} {args[3]:#x}')

                status = backend.dispatch(ql, number, name, args)

                if status == STATUS_NOT_IMPLEMENTED and startup.blocker is None:
                    startup.blocker = (number, name)
                    ql.emu_stop()

                return status

        return Tracing()

    def __build_process_parameters(self, address: int, size: int) -> int:
        ql = self.ql
        os = ql.os

        image_path = ntpath.join(os.userprofile, 'Desktop', ql.targetname)
        cmdline = self.loader.cmdline.rstrip(b'\x00').decode()
        curdir = os.profile.get('MISC', 'current_path')

        env = {'SystemRoot': os.windir, 'SystemDrive': os.profile.get('PATH', 'systemdrive')}
        env.update({str(key): str(value) for key, value in ql.env.items()})
        environment = ''.join(f'{key}={value}\x00' for key, value in env.items()) + '\x00'

        pointer = address + PARAMS_SIZE

        def string(offset: int, text: str) -> None:
            nonlocal pointer

            encoded = text.encode('utf-16le')

            ql.mem.write(address + offset, struct.pack('<HHIQ', len(encoded), len(encoded) + 2, 0, pointer))
            ql.mem.write(pointer, encoded + b'\x00\x00')

            pointer = ql.mem.align_up(pointer + len(encoded) + 2, 0x10)

        ql.mem.write(address, b'\x00' * PARAMS_SIZE)
        ql.mem.write(address, struct.pack('<III', size, PARAMS_SIZE, PARAMS_FLAGS_NORMALIZED))

        string(PARAMS_CURRENT_DIRECTORY, curdir)
        string(PARAMS_IMAGE_PATH_NAME, image_path)
        string(PARAMS_COMMAND_LINE, cmdline)

        for offset in (PARAMS_WINDOW_TITLE, PARAMS_DESKTOP, PARAMS_SHELL_INFO, PARAMS_RUNTIME_INFO):
            string(offset, '')

        encoded_env = environment.encode('utf-16le')

        ql.mem.write(pointer, encoded_env)
        ql.mem.write_ptr(address + PARAMS_ENVIRONMENT, pointer)
        ql.mem.write_ptr(address + PARAMS_ENVIRONMENT_SIZE, len(encoded_env))

        return address

    def __build_start_context(self, address: int, thread_start: int, entry: int) -> None:
        ql = self.ql
        teb = self.loader.TEB

        ql.mem.write(address, b'\x00' * CONTEXT_SIZE)

        ql.mem.write(address + CONTEXT_FLAGS, struct.pack('<I', CONTEXT_AMD64_FULL))
        ql.mem.write(address + CONTEXT_MXCSR, struct.pack('<I', 0x1f80))
        ql.mem.write(address + CONTEXT_EFLAGS, struct.pack('<I', 0x246))

        for _, offset, selector in CONTEXT_SEGMENTS:
            ql.mem.write(address + offset, struct.pack('<H', selector))

        # RtlUserThreadStart(entry, arg) runs the image entry point with the PEB as its argument
        values = {'rcx': entry, 'rdx': self.loader.TEB.PebAddress, 'rsp': teb.StackBase - 0x28, 'rip': thread_start}

        for name, offset in CONTEXT_REGISTERS:
            if name in values:
                ql.mem.write_ptr(address + offset, values[name], 8)
