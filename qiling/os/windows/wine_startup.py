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
import os
import struct
import time

import pefile

from typing import Callable, Mapping, Optional, Union

from qiling import Qiling
from qiling.exception import QlOutOfMemory
from qiling.os.const import POINTER
from qiling.os.windows import ntconsole, ntfile, nthandles, ntinfo, ntafd, ntlocale, ntmemory, ntnsi, ntregistry, ntsection, ntsync, ntthread, ntuser, scm, setupdi, wsunix
from qiling.os.windows import cpuid, hardware
from qiling.os.windows.machine import machine_of
from qiling.os.windows.ntmemory import unix_libraries_of
from qiling.os.windows.const import FILETIME_UNIX_EPOCH, MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, REG_TYPES, STATUS_SUCCESS
from qiling.os.windows.handle import Handle
from qiling.os.windows.ntsyscall import STATUS_NOT_IMPLEMENTED, NtSyscallArgs, NtSyscallTable, PythonBackend
from qiling.os.windows.thread import QlWindowsThread
from qiling.os.windows.winehooks import WineApiHooks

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


# the unix halves of the DLLs other than ntdll that are answered, by the name of the DLL
UNIX_LIBRARIES: dict[str, dict] = {'ws2_32.dll': wsunix.WS2_32, 'dnsapi.dll': wsunix.DNSAPI}


def unix_call(ql: Qiling, code: int, params: int, handle: int = 1) -> int:
    """Answer a call that Wine's ntdll, or another of its DLLs, makes to its unix half.

    Returns the NTSTATUS (or the call specific result, for wine_dbg_write) the guest should get. The unix half of ntdll has the handle 1;
    the others have what NtQueryVirtualMemory gave their DLLs, and nothing of theirs is answered.
    """

    if handle != 1:
        # the DLL that was given this handle, and what its unix half has
        base = next((base for base, value in unix_libraries_of(ql).items() if value == handle), None)
        image = next((image for image in ql.loader.images if image.base == base), None)
        function = UNIX_LIBRARIES.get(os.path.basename(image.path).casefold() if image else '', {}).get(code)

        if function is None:
            ql.log.warning(f'unix call {code} of the unix library {handle} is not implemented')

            return STATUS_NOT_IMPLEMENTED

        return function(ql, params)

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


def syscall_names(ql: Qiling, exports: Mapping[str, int]) -> dict:
    """The syscalls that the exports of a mapped DLL make, by number: each `Nt*` stub starts with `mov r10, rcx; mov eax, <number>`.
    The numbers belong to that build of the DLL."""

    names = {}

    for name, address in exports.items():
        if name.startswith('Nt'):
            stub = bytes(ql.mem.read(address, 8))

            if stub[:4] == b'\x4c\x8b\xd1\xb8':
                names[int.from_bytes(stub[4:8], 'little')] = name

    return names


def ntdll_syscall_table(ql: Qiling, exports: Mapping[Union[bytes, int], int]) -> NtSyscallTable:
    """Build the syscall table from the Nt* stubs of a mapped ntdll"""

    return NtSyscallTable(syscall_names(ql, {name.decode(): address for name, address in exports.items() if isinstance(name, bytes)}))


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
PARAMS_STANDARD_INPUT = 0x20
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


# the fields of KUSER_SHARED_DATA that are set, of Windows 10: the build, the type of product, whether that is valid and the architecture, the version, the features that the
# processor has (one byte for each of the PF_* of IsProcessorFeaturePresent), and the pages of memory
KUSD_TICK_COUNT_MULTIPLIER = 0x4
KUSD_INTERRUPT_TIME = 0x8
KUSD_SYSTEM_TIME = 0x14
KUSD_TICK_COUNT = 0x320
KUSD_NT_BUILD_NUMBER = 0x260
KUSD_NT_MAJOR_VERSION = 0x26c
KUSD_PROCESSOR_FEATURES = 0x274
KUSD_NUMBER_OF_PHYSICAL_PAGES = 0x2e8
PROCESSOR_ARCHITECTURE_AMD64 = 9

(PF_COMPARE_EXCHANGE_DOUBLE, PF_MMX_INSTRUCTIONS_AVAILABLE, PF_XMMI_INSTRUCTIONS_AVAILABLE, PF_RDTSC_INSTRUCTION_AVAILABLE, PF_PAE_ENABLED, PF_XMMI64_INSTRUCTIONS_AVAILABLE,
 PF_NX_ENABLED, PF_SSE3_INSTRUCTIONS_AVAILABLE, PF_COMPARE_EXCHANGE128, PF_FASTFAIL_AVAILABLE, PF_SSSE3_INSTRUCTIONS_AVAILABLE, PF_SSE4_1_INSTRUCTIONS_AVAILABLE,
 PF_SSE4_2_INSTRUCTIONS_AVAILABLE) = (2, 3, 6, 8, 9, 10, 12, 13, 14, 23, 36, 37, 38)

# size of the x64 TEB that Wine's ntdll uses, see winternl.h
TEB_SIZE = 0x1838

# offsets in the x64 TEB of what Wine's unix side initializes, see winternl.h
TEB_STACK_BASE = 0x8
TEB_STACK_LIMIT = 0x10
TEB_SELF = 0x30
TEB_CLIENT_ID = 0x40
TEB_PEB = 0x60
TEB_ACTIVATION_CONTEXT_STACK = 0x290
TEB_ACTIVATION_CONTEXT_STACK_POINTER = 0x2c8
TEB_REAL_CLIENT_ID = 0x7d8
TEB_STATIC_UNICODE_STRING = 0x1258
TEB_STATIC_UNICODE_BUFFER = 0x1268
TEB_DEALLOCATION_STACK = 0x1478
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

        # the services, registry values and environment that are made up, by default or by the file of the profile
        self.machine = machine_of(ql.os.profile.get('WINE', 'machine_file', fallback=''))
        self.cpu = self.machine.processors(ql.os.profile.getint('HARDWARE', 'number_processors'))

        ql.os.machine = self.machine

        # the network, so that what the profile allows to leave is checked before the run
        ntafd.network_of(ql)

        self.trace: list[tuple[int, Optional[str]]] = []
        self.start_ns = time.monotonic_ns()
        self.blocker: Optional[tuple[int, Optional[str]]] = None

    def init_teb(self) -> None:
        """Set the TEB fields that ntdll expects its unix half to have initialized, in the TEB of the main thread"""

        loader = self.loader
        thread = self.ql.os.thread_manager.cur_thread

        self.__init_thread_teb(loader.TEB.TebAddress, thread.id, loader.stack_address, loader.stack_address + loader.stack_size)

    def __init_thread_teb(self, teb: int, thread_id: int, stack_limit: int, stack_base: int) -> None:
        mem = self.ql.mem

        mem.write_ptr(teb + TEB_SELF, teb, 8)
        mem.write_ptr(teb + TEB_PEB, self.loader.TEB.PebAddress, 8)
        mem.write_ptr(teb + TEB_STACK_BASE, stack_base, 8)
        mem.write_ptr(teb + TEB_STACK_LIMIT, stack_limit, 8)
        mem.write_ptr(teb + TEB_DEALLOCATION_STACK, stack_limit, 8)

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

        for offset in (TEB_CLIENT_ID, TEB_REAL_CLIENT_ID):
            mem.write(teb + offset, struct.pack('<QQ', process, thread_id))

    def create_thread(self, start: int, argument: int, stack_size: int) -> QlWindowsThread:
        """Make a thread, as Wine's unix half does for NtCreateThreadEx: it has a TEB and a stack of its own and starts in
        ntdll, which runs `start(argument)` once it has set the thread up. The scheduler runs it when it is its turn."""

        ql = self.ql
        memory = ntmemory.memory_of(ql)
        ntdll = self.loader.import_address_table['ntdll.dll']

        status, teb, _ = memory.allocate(0, TEB_SIZE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)

        if status != STATUS_SUCCESS:
            raise QlOutOfMemory('no room for the TEB of a thread')

        status, stack, size = memory.allocate(0, stack_size or self.loader.stack_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)

        if status != STATUS_SUCCESS:
            raise QlOutOfMemory('no room for the stack of a thread')

        thread = QlWindowsThread(ql)
        thread.teb = teb

        self.__init_thread_teb(teb, thread.id, stack, stack + size)

        # the start context is on the stack, which ends with it: ntdll continues from it, and this far below the start
        # context, the stack the function runs on is clear of it
        context = stack + size - CONTEXT_SIZE
        self.__build_start_context(context, ntdll[b'RtlUserThreadStart'], start, argument, context - 0x28)

        # the thread starts as the main one did, in LdrInitializeThunk(CONTEXT *context, ...); there is nowhere to return to
        registers = ql.arch.regs.save()
        registers.update(rip=ntdll[b'LdrInitializeThunk'], rsp=context - 0x28, rcx=context, rdx=0, r8=0, r9=0, gsbase=teb)

        thread.saved_context = registers

        return thread

    def init_shared_data(self) -> None:
        """Put what the machine is in the shared data that user mode reads (KUSER_SHARED_DATA, in the layout of Windows 10): the version, the processor and the features
        that it has, and the memory"""

        ql = self.ql
        address = ql.os.profile.getint('OS64', 'KI_USER_SHARED_DATA')

        ecx, edx = cpuid.native(1)[2], cpuid.native(1)[3]
        features = bytearray(64)

        for feature, present in (
            (PF_COMPARE_EXCHANGE_DOUBLE, True), (PF_MMX_INSTRUCTIONS_AVAILABLE, edx >> 23 & 1), (PF_XMMI_INSTRUCTIONS_AVAILABLE, edx >> 25 & 1), (PF_RDTSC_INSTRUCTION_AVAILABLE, edx >> 4 & 1),
            (PF_PAE_ENABLED, edx >> 6 & 1), (PF_XMMI64_INSTRUCTIONS_AVAILABLE, edx >> 26 & 1), (PF_NX_ENABLED, True), (PF_SSE3_INSTRUCTIONS_AVAILABLE, ecx & 1),
            (PF_COMPARE_EXCHANGE128, ecx >> 13 & 1), (PF_FASTFAIL_AVAILABLE, True), (PF_SSSE3_INSTRUCTIONS_AVAILABLE, ecx >> 9 & 1), (PF_SSE4_1_INSTRUCTIONS_AVAILABLE, ecx >> 19 & 1),
            (PF_SSE4_2_INSTRUCTIONS_AVAILABLE, ecx >> 20 & 1)
        ):
            features[feature] = int(bool(present))

        mem = ql.mem
        mem.write(address + KUSD_NT_BUILD_NUMBER, struct.pack('<IIBxH', int(self.machine.os.build), ql.os.profile.getint('SYSTEM', 'productType'), 1, PROCESSOR_ARCHITECTURE_AMD64))
        mem.write(address + KUSD_NT_MAJOR_VERSION, struct.pack('<II', ql.os.profile.getint('SYSTEM', 'majorVersion'), ql.os.profile.getint('SYSTEM', 'minorVersion')))
        mem.write(address + KUSD_PROCESSOR_FEATURES, bytes(features))
        mem.write_ptr(address + KUSD_NUMBER_OF_PHYSICAL_PAGES, self.machine.memory.total_mb * (1 << 20) // 0x1000, 4)
        mem.write_ptr(address + KUSD_TICK_COUNT_MULTIPLIER, 1 << 24, 4)    # the tick count is in milliseconds

        self.update_shared_time()

    def update_shared_time(self) -> None:
        """Bring the clocks of the shared data up to date (what GetTickCount and GetSystemTimeAsFileTime read without a syscall): they follow the
        clock of the threads, which moves forward when every thread is waiting. Called at every syscall, which is the only time the guest lets us."""

        ql = self.ql
        address = ql.os.profile.getint('OS64', 'KI_USER_SHARED_DATA')
        now = ql.os.thread_manager.now()

        # the machine has been up for a minute when the process starts
        uptime = (now - self.start_ns) // 100 + 600_000_000
        system = FILETIME_UNIX_EPOCH + (time.time_ns() + ql.os.thread_manager.clock_skew) // 100

        def ksystem_time(value: int) -> bytes:
            # low, then the high part twice: the guest reads high1, low, high2 until the two highs agree
            return struct.pack('<III', value & 0xffffffff, value >> 32, value >> 32)

        ql.mem.write(address + KUSD_INTERRUPT_TIME, ksystem_time(uptime))
        ql.mem.write(address + KUSD_SYSTEM_TIME, ksystem_time(system))
        ql.mem.write(address + KUSD_TICK_COUNT, ksystem_time(uptime // 10_000))

    def init_registry(self) -> None:
        """Make the registry values that Wine's own boot (wineboot) puts in a prefix and that the DLLs rely on: the name of the
        computer, from the profile, unless the hives have them"""

        regconf = self.ql.os.registry_manager.regconf
        computer = self.ql.os.profile.get('SYSTEM', 'computername')

        seeds = (
            ('System\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName', 'ComputerName', computer.upper()),
            ('System\\CurrentControlSet\\Services\\Tcpip\\Parameters', 'Hostname', computer),
            ('System\\CurrentControlSet\\Services\\Tcpip\\Parameters', 'Domain', '')
        )

        for key, name, value in seeds:
            path = f'HKEY_LOCAL_MACHINE\\{key}'

            if not any(existing.casefold() == name.casefold() for existing, _, _ in self.ql.os.registry_manager.values(path)):
                regconf.write(regconf.canonical_key(path) or path, name, REG_TYPES['REG_SZ'], value)

        # what the machine is made of, where the system keeps it, unless the hives have it
        for key, values in hardware.registry_values(self.machine, self.cpu, self.ql.os.username, self.ql.os.windir).items():
            canonical = regconf.canonical_key(key) or key
            existing = {name.casefold() for name, _, _ in self.ql.os.registry_manager.values(key)}

            for name, value in values.items():
                if name.casefold() not in existing:
                    regconf.write(canonical, name, REG_TYPES[value.type], value.data)

        # what the machine file says is there as well, and is the last word
        for key, values in self.machine.registry.items():
            key = regconf.canonical_key(key) or key

            for name, value in values.items():
                regconf.write(key, name, REG_TYPES[value.type], value.data)

        scm.seed_services(self.ql, self.machine.services)

    def init_apiset(self) -> None:
        """Point the PEB at the api set schema, the way Wine's unix half does: it is the `.apiset` section of apisetschema.dll"""

        ql = self.ql
        path = ql.os.path

        host = path.virtual_to_host_path(ntpath.join(ql.os.winsys, 'apisetschema.dll'))

        if not os.path.isfile(host):
            host = path.host_casefold_path(host)

        if host is None:
            ql.log.warning('apisetschema.dll is not in the system directory: api set dlls will not be found')

            return

        pe = pefile.PE(host, fast_load=True)
        section = next((section for section in pe.sections if section.Name.rstrip(b'\x00') == b'.apiset'), None)

        if section is None:
            ql.log.warning('apisetschema.dll has no .apiset section')

            return

        data = section.get_data()

        status, schema, _ = ntmemory.memory_of(ql).allocate(0, len(data), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)
        assert status == STATUS_SUCCESS

        ql.mem.write(schema, data)
        self.loader.PEB.ApiSetMap = schema

    def prepare(self) -> int:
        """Set everything up and return the address to start emulating from."""

        ql = self.ql
        ntdll = self.loader.import_address_table['ntdll.dll']

        self.init_teb()
        self.init_shared_data()
        cpuid.install(ql, self.cpu)
        self.init_apiset()
        self.init_registry()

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

        # as for any thread, the context is at the top of the stack: ntdll clears the stack below it before it continues from it
        context = self.loader.TEB.StackBase - CONTEXT_SIZE
        self.__build_start_context(context, ntdll[b'RtlUserThreadStart'], exe_entry, self.loader.TEB.PebAddress, context - 0x28)

        self.backend.register('NtContinue')(nt_continue)
        nthandles.register(self.backend)
        ntmemory.register(self.backend)
        ntfile.register(self.backend)
        ntconsole.register(self.backend)
        ntnsi.register(self.backend)
        ntafd.register(self.backend)
        ntsection.register(self.backend)
        ntregistry.register(self.backend)
        ntinfo.register(self.backend)
        ntlocale.register(self.backend)
        ntsync.register(self.backend)
        ntthread.register(self.backend, self.create_thread)
        ntuser.register(self.backend)

        table = ntdll_syscall_table(ql, ntdll)
        dispatcher = ql.os.enable_nt_syscalls(table, self.__tracing(self.backend))
        dispatcher.trace = ql.os.profile.getboolean('WINE', 'trace_syscalls', fallback=False)

        # the api hooks of the user go on the exports of every dll as it is mapped, ntdll's own included
        hooks = WineApiHooks(ql, {**scm.EMULATIONS, **setupdi.EMULATIONS})
        # win32u makes syscalls of its own, which are known once it is mapped
        ql.os.nt_image_listeners = [hooks.on_image, lambda exports: table.extend(syscall_names(ql, exports))]
        hooks.on_image({name.decode(): address for name, address in ntdll.items() if isinstance(name, bytes)})

        entry = ntdll[b'LdrInitializeThunk']

        # LdrInitializeThunk(CONTEXT *context, ULONG_PTR, ULONG_PTR, ULONG_PTR)
        ql.os.fcall.call_native(entry, ((POINTER, context), (POINTER, 0), (POINTER, 0), (POINTER, 0)), exit_stub)

        return entry

    def __on_unix_call(self, ql: Qiling) -> None:
        # __wine_unix_call_dispatcher(unixlib_handle_t handle, unsigned int code, void *args)
        regs = ql.arch.regs

        regs.rax = unix_call(ql, regs.edx, regs.r8, regs.rcx)

    def __tracing(self, backend):
        startup = self

        class Tracing:
            def dispatch(self, ql: Qiling, number: int, name: Optional[str], args: NtSyscallArgs) -> Optional[int]:
                startup.trace.append((number, name))
                startup.update_shared_time()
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

        # what a Windows session has in its environment, which programs and the C runtime look for
        drive = os.profile.get('PATH', 'systemdrive').rstrip('\\')

        env = {
            'ALLUSERSPROFILE': ntpath.join(drive, 'ProgramData'),
            'APPDATA': ntpath.join(os.userprofile, 'AppData', 'Roaming'),
            'COMPUTERNAME': os.profile.get('SYSTEM', 'computername').upper(),
            'ComSpec': ntpath.join(os.winsys, 'cmd.exe'),
            'HOMEDRIVE': drive,
            'HOMEPATH': os.userprofile[len(drive):],
            'LOCALAPPDATA': ntpath.join(os.userprofile, 'AppData', 'Local'),
            'OS': 'Windows_NT',
            'Path': f'{os.winsys};{os.windir}',
            'PATHEXT': '.COM;.EXE;.BAT;.CMD;.VBS;.JS;.WSF;.MSC',
            'ProgramData': ntpath.join(drive, 'ProgramData'),
            'ProgramFiles': ntpath.join(drive, 'Program Files'),
            'SystemDrive': drive,
            'SystemRoot': os.windir,
            'TEMP': ntpath.join(os.windir, 'Temp'),
            'TMP': ntpath.join(os.windir, 'Temp'),
            'USERNAME': os.username,
            # what Wine's unix half adds to the environment, and kernelbase reads (GetUserNameW)
            'WINEUSERNAME': os.username,
            'USERPROFILE': os.userprofile,
            'windir': os.windir
        }
        env.update(hardware.environment(self.cpu))
        env.update(self.machine.environment)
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

        # the standard streams are those of the emulator
        for i, (name, readable) in enumerate((('stdin', True), ('stdout', False), ('stderr', False))):
            handle = Handle(obj=ntfile.NtStandardStream(ql, name, readable), name=name)
            os.handle_manager.append(handle)

            ql.mem.write_ptr(address + PARAMS_STANDARD_INPUT + i * 8, handle.id, 8)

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

    def __build_start_context(self, address: int, thread_start: int, entry: int, argument: int, sp: int) -> None:
        ql = self.ql

        ql.mem.write(address, b'\x00' * CONTEXT_SIZE)

        ql.mem.write(address + CONTEXT_FLAGS, struct.pack('<I', CONTEXT_AMD64_FULL))
        ql.mem.write(address + CONTEXT_MXCSR, struct.pack('<I', 0x1f80))
        ql.mem.write(address + CONTEXT_EFLAGS, struct.pack('<I', 0x246))

        for _, offset, selector in CONTEXT_SEGMENTS:
            ql.mem.write(address + offset, struct.pack('<H', selector))

        # RtlUserThreadStart(entry, arg) runs the entry point of the thread with its argument: for the main thread, the image
        # entry point with the PEB
        values = {'rcx': entry, 'rdx': argument, 'rsp': sp, 'rip': thread_start}

        for name, offset in CONTEXT_REGISTERS:
            if name in values:
                ql.mem.write_ptr(address + offset, values[name], 8)
