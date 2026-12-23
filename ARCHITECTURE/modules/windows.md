---
eatmycode_version: "2.1.0"
---

# Windows API Emulation

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing qiling/os/windows/, Win32/NT APIs, handles, registry, fibers or guest thread/process state.

## Responsibility and Status

This module owns Win32/NT API emulation, the process environment, handles, the
registry, the clipboard, fibers and guest thread management. It works in two
modes:

- **Default mode.** Win32 APIs are Python hooks. Comprehensive Windows
  behavior is unverified.
- **Wine mode** (experimental, opt-in with `[WINE] enabled = true`). Wine's own
  DLLs run natively, and Qiling answers the NT syscalls under them. See
  [Wine mode](#wine-mode).

PE parsing belongs to loaders. UEFI and DOS have separate owners.

## Code Map

Default mode and shared code:

| Path / symbol | Role |
| --- | --- |
| [windows.py](../../qiling/os/windows/windows.py): `QlOsWindows` | Process setup, API dispatch and execution |
| [fncc.py](../../qiling/os/windows/fncc.py): `winsdkapi` | API prototype/CC decorator and ENTER/EXIT hooks |
| [dlls/](../../qiling/os/windows/dlls/), [api.py](../../qiling/os/windows/api.py) | DLL hook implementations and exported namespace |
| [handle.py](../../qiling/os/windows/handle.py): `HandleManager`; [registry.py](../../qiling/os/windows/registry.py): `RegistryManager` | Guest object IDs and hive/overlay state |
| [thread.py](../../qiling/os/windows/thread.py): `QlWindowsThread`, `QlWindowsThreadManagement` | Cooperative scheduler: round robin on a code hook, waits, suspend counts, timers, `leave()` to switch threads from inside a syscall |
| [fiber.py](../../qiling/os/windows/fiber.py), [structs.py](../../qiling/os/windows/structs.py), [wdk_const.py](../../qiling/os/windows/wdk_const.py) | Fibers, guest layouts and driver constants |
| [test_pe.py](../../tests/test_pe.py), [test_pe_sys.py](../../tests/test_pe_sys.py), [test_peshellcode.py](../../tests/test_peshellcode.py), [tests/](../../tests/) `test_windows*.py`; [examples/src/windows/](../../examples/src/windows/) | User/kernel/shellcode and C/C++ fixtures |

Wine mode (all in `qiling/os/windows/` unless a path is given):

| Path / symbol | Role |
| --- | --- |
| [ntsyscall.py](../../qiling/os/windows/ntsyscall.py): `NtSyscallDispatcher`, `NtSyscallTable`, `PythonBackend` | The NT syscall seam. Decodes the syscall number and arguments, calls a backend, returns the NTSTATUS in `rax`. Enabled per run with `QlOsWindows.enable_nt_syscalls`. |
| [wine_startup.py](../../qiling/os/windows/wine_startup.py): `WineStartup`, `unix_call`, `nt_continue` | Plays Wine's unix side: dispatcher slots, unix calls, process parameters, start context, TEB/PEB, shared data, registry seeds, environment. |
| [winehooks.py](../../qiling/os/windows/winehooks.py): `WineApiHooks` | `set_api` for Wine mode: address hooks on the exports of every mapped DLL. |
| [nthandles.py](../../qiling/os/windows/nthandles.py) | `NtClose`, `NtDuplicateObject`, `NtQueryObject`, the object directory. Current process only. |
| [ntmemory.py](../../qiling/os/windows/ntmemory.py): `NtVirtualMemory`, `memory_of` | NT virtual memory (reserve, commit, protect, free) over `ql.mem`, and the views of sections. |
| [ntsection.py](../../qiling/os/windows/ntsection.py): `NtSection` | `NtCreateSection`, `NtMapViewOfSection`, `NtUnmapViewOfSection`, `NtQuerySection`. |
| [ntfile.py](../../qiling/os/windows/ntfile.py): `NtFile`, `NtDevice` | File syscalls over the rootfs, directory queries, and device objects. |
| [ntregistry.py](../../qiling/os/windows/ntregistry.py): `NtKey` | Registry syscalls over `RegistryManager`. |
| [ntinfo.py](../../qiling/os/windows/ntinfo.py) | Information syscalls: system, process, token, volume, time. |
| [ntlocale.py](../../qiling/os/windows/ntlocale.py) | NLS files and the default locale. |
| [ntthread.py](../../qiling/os/windows/ntthread.py), [ntsync.py](../../qiling/os/windows/ntsync.py): `NtEvent`, `NtMutant`, `NtWait` | Thread, event, mutant, semaphore and wait syscalls. |
| [ntconsole.py](../../qiling/os/windows/ntconsole.py) | The console driver ioctls of the standard handles. |
| [ntuser.py](../../qiling/os/windows/ntuser.py): `NtClipboard` | win32u syscalls: the clipboard and a few others. |
| [machine.py](../../qiling/os/windows/machine.py): `Machine` | The made-up machine, read from a JSON file. |
| [hardware.py](../../qiling/os/windows/hardware.py), [cpuid.py](../../qiling/os/windows/cpuid.py), [smbios.py](../../qiling/os/windows/smbios.py) | What the machine looks like: registry values, the CPUID instruction, the SMBIOS table. |
| [scm.py](../../qiling/os/windows/scm.py) | The service control manager. |
| [setupdi.py](../../qiling/os/windows/setupdi.py) | Device enable and disable through setupapi. |
| [vnet.py](../../qiling/os/windows/vnet.py) | The made-up network: sockets, made-up servers. |
| [ntafd.py](../../qiling/os/windows/ntafd.py) | `\Device\Afd`, which Wine's `ws2_32` makes its sockets with. |
| [ntnsi.py](../../qiling/os/windows/ntnsi.py), [ntnsitables.py](../../qiling/os/windows/ntnsitables.py) | `\\.\Nsi`: the ICMP echo of `ping`, and the adapter, address and route tables. |
| [wsunix.py](../../qiling/os/windows/wsunix.py) | The unix halves of `ws2_32` and `dnsapi`: name resolution and DNS servers. |
| [netforward.py](../../qiling/os/windows/netforward.py) | The only code that reaches the host's network, and only where the profile allows it. |
| [winecollector.py](../../examples/scripts/winecollector.py), [wine-10.0-debian.json](../../examples/scripts/wine-10.0-debian.json) | Overlay Wine's DLLs onto a rootfs copy. The manifest pins SHA-256 for Debian `libwine` 10.0~repack-6. |
| [winecoverage.py](../../examples/scripts/winecoverage.py) | Runs a corpus in both modes and tabulates how far each gets. |

## Local Conventions

Use the [root baseline](../../ARCHITECTURE.md#code-conventions).
`hook_<API>` functions use `@winsdkapi(cc=..., params=...)`, then receive
`(ql, address, params)` via the wrapper. Preserve Windows API capitalization,
A/W variants and target-width typedefs. Extend the owning DLL file/API export
path; the SDK stub helper is owned by extensions and is not an authoritative
implementation. No universal Windows fixture compiler version is declared.

## Contracts and Invariants

Default mode:

- `hook_winapi` recognizes addresses in loader `import_symbols`, resolves
  names/ordinals and user CALL hooks, then built-in hooks. Missing APIs warn
  or fail under `debug_stop`; implementation exceptions become
  `QlErrorSyscallError` (`windows.py`).
- `winsdkapi` selects calling convention and delegates decoding, ENTER/EXIT
  hooks and unwind to shared OS/fcall. Stack cleanup and return width must
  match x86 versus x64; API success/error conventions remain API-specific.
- Handles are guest identities around host/Python objects, not native
  Windows handles. Registry hives come from the rootfs. The manager persists
  its overlay after a normal `run()`. Maintain host-file/path boundaries when
  adding APIs.
- Process PEB/TEB, segment bases and thread contexts couple this module to
  PE initialization and architecture utilities. Base OS save/restore does
  not capture the entire Windows environment.

### Wine mode

Wine mode is off by default and needs the DLL overlay (see
[Wine DLL Overlay](#wine-dll-overlay)). It is x64 only. Wine's DLLs are not
part of the repository.

**Startup**

- Only Wine's `ntdll` is mapped natively (`load_dll(..., native=True)`):
  its exports are not intercepted, its imports are not resolved, and it has no
  `DllMain`. The process starts in `LdrInitializeThunk` through `WineStartup`.
- Wine's ntdll then loads every other DLL itself, using syscalls.
  `ql.loader.images` lists them as sections are mapped. The PEB/LDR lists that
  the guest sees are ntdll's own.
- The main stack is at least the image's `SizeOfStackReserve`. The start
  CONTEXT sits at the top of the stack, as for any thread.
- The loader reserves the full Wine TEB (`TEB_SIZE`), so its fields do not
  overlap the PEB. `init_teb` sets the fields that Wine's unix side owns.
- `PEB->ApiSetMap` is the `.apiset` section of the overlay's `apisetschema.dll`
  (`init_apiset`).
- `RTL_USER_PROCESS_PARAMETERS` carries handles of the standard streams
  (`NtStandardStream`). They refer to the current `ql.os.stdin/stdout/stderr`,
  looked up at each use, and are never closed.
- `create_thread` makes a thread the way the unix side does: TEB and stack from
  NT memory, a start context on its stack, starting in `LdrInitializeThunk`.
  It is checked structurally and has not been run through ntdll.
- `init_registry` adds the values that wineboot would put in a prefix, unless
  the hives already have them. It then adds the values that the machine
  describes (see [The made-up machine](#the-made-up-machine)).
- The environment is that of a Windows session (`Path`, `PATHEXT`, `ComSpec`,
  `USERPROFILE`, `TEMP` and others from the profile, and `WINEUSERNAME`, which
  Wine's unix half adds and `GetUserNameW` reads).
- NT allocations and section views never get addresses below 64 KB
  (`LOWEST_USER_ADDRESS`), so a null pointer is never valid.
- The system time zone is UTC.
- A run that ends normally saves the registry overlay to
  `<rootfs>/registry/<exe>_diff.json`, so keys made by one run are found by the
  next.

**Syscalls**

- `NtSyscallDispatcher(table, backend)` is called with `ql` from a guest
  `syscall` hook. It decodes the arguments per the Windows x64 convention
  (`r10`, `rdx`, `r8`, `r9`, then the stack at `rsp+0x28`), calls
  `backend.dispatch(ql, number, name, args)` and writes the 32-bit NTSTATUS to
  `rax`.
- Unimplemented or unknown syscalls log and return `STATUS_NOT_IMPLEMENTED`.
  With no handler, the first syscall stops the run and is kept in
  `WineStartup.blocker`. All syscalls are recorded in `WineStartup.trace`.
- Backends are interchangeable. `PythonBackend` is the in-process one.
  `ql.os.enable_nt_syscalls(table, backend=None)` hooks the x64 `syscall`
  instruction and returns the dispatcher. x86 guests are rejected and enabling
  twice raises. Without this call nothing is intercepted.
- The dispatcher compensates `rip` for Unicorn skipping the 2-byte `syscall`
  after the hook, so a handler may set `rip` as it means it. A handler that
  returns no status (every register set) is always compensated, even if it
  lands on the same address.
- `[WINE] trace_syscalls = true` (or `dispatcher.trace`) logs each syscall with
  its name, first four arguments and status, at info level.

**Handles, memory, files and registry**

- `HandleManager.predefined` (standard streams, registry roots) are not kernel
  handles. `NtClose` and `NtDuplicateObject` reject them with
  `STATUS_INVALID_HANDLE` and never remove them. The pseudo handles -1..-6 are
  accepted by `NtClose` and ignored.
- A handle is 32 bits wide for the system. A sign-extended 32-bit handle is
  looked up as the 32-bit one (`normalize_handle`).
- `NtQueryObject` uses the real class numbers (basic 0, name 1), unlike
  `ObjectBasicInformation` in `const.py`, which the older `ZwQueryObject` shim
  depends on.
- NT memory (`ntmemory.py`) is a separate model from the heap-based
  `VirtualAlloc` shim. An allocation is mapped with no access and split into
  runs of reserved or committed pages. Reserved pages report `Protect = 0`.
  - Memory that other code mapped (images, stacks, TEB) can be queried and
    re-protected, but not freed (`STATUS_UNABLE_TO_FREE_VM`).
  - Views of sections are removed with `NtUnmapViewOfSection`, not
    `NtFreeVirtualMemory`.
  - `ZeroBits` and top-down allocation are ignored.
  - A section view of a file is a private copy taken at map time.
  - PE images are mapped without relocation and the call returns
    `STATUS_IMAGE_NOT_AT_BASE`, which tells Wine's loader to relocate them.
- File syscalls resolve names through `ql.os.path` (rootfs containment, case
  insensitive). Only `\??\` and `\DosDevices\` names and directory-relative
  opens are supported. Devices are opened through `NtDevice` objects.
- Registry syscalls support the `\Registry\Machine` and `\Registry\User\<sid>`
  trees (every sid is the current user). Names are case-insensitive. Keys
  created and values set go to the `RegConf` overlay and are saved at the end
  of the run, with binary values as hex text. Keys of the hive files cannot be
  deleted (`STATUS_ACCESS_DENIED`).

**Limits of the syscalls**

- Files: `NtFsControlFile` answers `FSCTL_GET_OBJECT_ID` only (an id made from
  the device and the inode). `NtSetInformationFile` handles times, position,
  end of file and delete on close, not renames. `NtQueryDirectoryFile[Ex]` is
  synchronous only. It supports the directory, full, both, id-both, id-full and
  names classes, lists `.` and `..` first and then by name, matches DOS
  wildcards, and keeps the pattern of the first call per handle.
- Registry: `NtNotifyChangeKey` is asynchronous only and stays pending.
  `NtQueryKey` gives basic, full, name, cached and node information, without a
  last write time.
- Named objects (events, mutants, semaphores) live in one flat table below
  `\BaseNamedObjects` and the other directories that `NtOpenDirectoryObject`
  opens. Named sections do not exist.
- Information: the volume is the one of the machine file (default: a 25 GB NTFS
  volume labelled QILING), whatever the host has. Tokens are those of an
  administrator, with the user SID from the profile.
- The clipboard (`ntuser.py`) is the process's own, with one open thread at a
  time. Results that are handles use `Wide`.
- The console is an empty 80x25 screen. Input comes from the standard input of
  the emulator, a line at a time, and nothing left is the end of the file.

**API hooks**

- `ntsection.py` (and `prepare` for ntdll) tell `ql.os.nt_image_listeners`
  about the named, non-forwarded exports of each mapped image.
  `WineApiHooks` puts address hooks on those that `ql.os.user_defined_api`
  names, so `set_api` must come before the run.
- CALL handlers get the shim signature `(ql, address, name)`. A `winsdkapi`
  handler reads its parameters and returns by itself.
- ENTER and EXIT cannot know the prototype, so `params` is empty and the return
  value of EXIT is `rax`. Two live calls of one function share their EXIT hooks.
- The emulator has handlers of its own for functions that need what is not
  there: `scm.py` and `setupdi.py`. A user's CALL hook replaces them.

**Threads and waits** (`thread.py`, `ntthread.py`, `ntsync.py`)

- One thread runs at a time. Every `QlWindowsThread` carries its registers,
  including `gsbase`, which is the address of its TEB. Threads made by NT
  syscalls have a TEB of their own. The threads of the API emulation share the
  loader's.
- A thread is scheduled when `is_runnable()`: it is running, not waiting for a
  thread of the older `waitforthreads` list, not suspended, and has no wait
  that is still on.
- A syscall that cannot go on (wait, self suspend, terminate) calls
  `thread_manager.leave()`. It saves the thread to resume after the `syscall`
  instruction with the status of the syscall, restores another thread and
  returns None, which makes the dispatcher compensate `rip`.
- Objects that signal (`NtEvent`, `NtMutant`, threads) complete the waits of
  other threads at once (`wake_waiters`). A wait that is satisfied takes the
  object: a synchronization event is cleared and a mutant is owned.
- Time is the thread manager's clock: host monotonic time plus a skew. When no
  thread can run, the clock goes forward to the first deadline instead of the
  emulator sleeping. When there is no deadline, the emulation stops with an
  error (deadlock).
- `add_timer` runs a function when the clock reaches a deadline. It completes
  requests that have a timeout.
- `idle_hooks` run when no thread can run. A hook may wait a little, in real
  time, for something outside the emulator (a forwarded connection) and says
  whether something came.
- A mutant that its thread leaves owned is abandoned when the thread
  terminates. The last thread to terminate stops the emulation. Thread ids
  start at 1.
- `ntthread.register(backend, factory)` takes the function that makes a thread,
  because stacks and TEBs depend on how the process was started.

### The made-up machine

Programs look at the machine they run on, and the emulator has to answer
something. `machine.py` holds the answers.

- The defaults describe a plain desktop with invented names. Nothing is
  recorded from a real machine.
- `[WINE] machine_file` names a JSON file that changes them. See
  [wine-machine.example.json](../../examples/scripts/wine-machine.example.json).
  An unknown entry or an invalid value is an error that says where, raised when
  the process is created.
- The sections are `cpu`, `memory`, `bios`, `os`, `volume`, `devices` and
  `add_devices`, `adapters`, `hosts`, `servers`, `services` and `add_services`,
  `registry`, and `environment`.
- `hardware.py` turns them into registry values, where the hives lack them
  (`HARDWARE\DESCRIPTION\System`, `CurrentVersion`, `Enum`, `Control\Class`,
  `DEVICEMAP\Scsi`, `Services\disk\Enum`) and into processor variables of the
  environment. The `registry` section of the file always has the last word.
- `cpuid.py` answers the CPUID instruction: vendor, brand, signature, number of
  logical processors, and no hypervisor bit. The features are those of Unicorn,
  since a feature that the emulator cannot run would crash the program that
  trusts it.
- `smbios.py` builds the SMBIOS table that `NtQuerySystemInformation` gives for
  `RSMB`.
- `ntinfo.py` reads the machine for the system, performance and processor
  information, the volume and the affinity. `WineStartup.init_shared_data`
  writes the version, the features, the memory and the clocks in
  `KUSER_SHARED_DATA`.

### Services and devices

- `scm.py` replaces the service control manager functions of advapi32 (which
  would ask `services.exe` over RPC) through `WineApiHooks`: open, create,
  start, control, query, change, enumerate and delete.
- A service is its key under `CurrentControlSet\Services` and whether it runs.
  Starting one only marks it running: neither the program nor the driver is
  run. The mark lasts for the run. The services that run at the start come from
  the machine.
- `setupdi.py` adds what Wine's setupapi lacks for a program that enables or
  disables a device. `SetupDiSetClassInstallParamsW` is a stub that fails in
  Wine, and `SetupDiCallClassInstaller` has no default action for
  `DIF_PROPERTYCHANGE`. Here the first keeps the parameters per device, and the
  second sets or clears `CONFIGFLAG_DISABLED` in `ConfigFlags` of the device
  under `Enum` (or `CSConfigFlags` for the hardware profile). Every other
  function is Wine's own code.
- The device of an `SP_DEVINFO_DATA` is found through Wine 10.0's own
  `struct device`: `Reserved`, then `instanceId` at offset 24. A different Wine
  build needs these offsets checked. Only the devices of the machine file exist.

### Networking

Wine's `ws2_32` makes its sockets on `\Device\Afd`. `ntafd.py` answers its
ioctls with the sockets of `vnet.py`, a network that exists only inside the
emulator.

- **What works.** Streams and datagrams of IPv4: create, bind, listen, accept,
  connect, send and receive messages, shutdown, names, select and poll,
  `WSAEventSelect`, options, non-blocking mode.
- **Who can talk.** The sockets of the process, over the loopback and the
  machine's own addresses, and made-up servers. A made-up server is a
  `vnet.Server` or a function given to `ql.os.network.add_server`, or an entry
  of `servers` in the machine file.
- **Waiting.** A request that has to wait (data, accept, a ready socket) stays
  pending, with STATUS_PENDING and its event cleared. It completes, and the
  event is set, when the socket changes or its timeout arrives on the thread
  manager's clock.
- **Other addresses.** A connection times out after 21 s of the virtual clock,
  without the emulator waiting. A datagram is lost. What a run tried to reach is
  in `ql.os.network.events`.
- **Names.** `getaddrinfo`, `gethostbyname`, `gethostbyaddr` and `getnameinfo`
  resolve from the machine: `localhost`, its own name, and `hosts` of the
  machine file. `dnsapi` gets the DNS servers of the adapters and an empty
  search list.
- **Adapters.** `ntnsitables.py` answers the `Nsi` table requests (interfaces,
  addresses, routes, statistics) from the machine's adapters and a loopback,
  so `GetAdaptersAddresses`, `GetAdaptersInfo` and `ipconfig` work. `ping`
  works through the ICMP echo ioctl of `ntnsi.py`: loopback addresses reply and
  the others time out.
- **The host.** Nothing reaches the host unless the profile says so.
  `[WINE] network_allow` is empty by default, which denies everything. It takes
  a list of `[tcp:|udp:]address[/prefix][:port]` rules (see `netforward.py`).
  A connection or datagram to an allowed destination is made by the host and
  logged as a warning. This comes after the made-up servers and before the
  timeout. The host never resolves names. When every thread waits, the emulator
  waits (up to a second at a time) for the host's sockets.

## Dependencies and Boundaries

Read [loaders](loaders.md) when import symbols or process structures change,
[OS base](os-base.md) for pointers, paths and fcall, [arch](arch.md) for
calling conventions and segments, [debugger](debugger.md) for breakpoints.
Win32 hook behavior should stay within this owner; do not move it into
shared dispatch just to support one DLL or driver.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| DLL/API handler | Decorator prototype, export, A/W and error handling | Matching PE/API test; OS base if marshalling changes |
| Handle/registry/thread state | Ownership/lifetime, guest structs, persistence | Existing Windows regression + PE initialization case |
| NT syscall handler | Register on `PythonBackend` by syscall name; table numbers are per DLL build | `tests/test_windows_ntsyscall.py`; argument decoding is x64 only |
| Thread, wait or scheduler change | `thread.py`, `ntthread.py`, `ntsync.py`; the shim threads (`CreateThread`) use the same scheduler | `tests/test_windows_ntsync.py`, `tests/test_windows_ntthread.py` (two-thread handshake in guest code) |
| Something the machine describes | `machine.py` (validation), then `hardware.py`, `cpuid.py`, `smbios.py` or `ntinfo.py` | `tests/test_windows_machine.py` and the test of the module; the example JSON and this page |
| Sockets, names or adapters | `vnet.py`, `ntafd.py`, `wsunix.py`, `ntnsitables.py` | `tests/test_windows_vnet.py`, `test_windows_ntafd.py`, `test_windows_wsunix.py`, `test_windows_ntnsitables.py` |
| Anything that can reach the host | `netforward.py` only; keep deny by default | `tests/test_windows_netforward.py`; review as a security change |
| Driver API or shellcode | WDK structures, loader path and CC | `test_pe_sys.py` or `test_peshellcode.py`; loader/arch owners |

## Verification

Default mode, from `tests/`:

- `python -m unittest test_pe.PETest.test_pe_win_x86_hello test_pe.PETest.test_pe_win_x8664_hello`
  passes on the current rootfs.
- The whole `test_pe` has 25 tests. `test_pe_win_x8664_clipboard` errors, also
  on a clean checkout.
- Windows CI uses `test_pe.bat` after collecting system libraries; see
  [tooling](cli-build.md).

NT seam and Wine mode:

- Run `QL_WINE_ROOTFS=<overlay rootfs> ./test_wine.sh` from `tests/`. About 450
  tests pass with the overlay (448 at the last full run).
- Without the overlay, the tests that need Wine's DLLs skip with their reason.
  The unit tests of the seam, the syscalls, the machine and the network need no
  Wine DLLs and always run.
- CI does not run the Wine tests, because the DLLs are not in the repository.
  A job would have to fetch `libwine` and run `winecollector.py` first.
- Run tests from `tests/` with `PYTHONPATH=..`, or an installed `qiling` shadows
  the checkout.

## Wine DLL Overlay

Wine's PE DLLs are not shipped (LGPL, and large). Build the overlay on a
**copy** of `examples/rootfs/x8664_windows`, never on the shared fixture
checkout, so the overlay stays out of git.

```
winecollector.py --wine-dir <dir holding x86_64-windows> --rootfs <rootfs copy> \
    --wine-version <v> [--nls-dir <dir of the *.nls files>] [--expect <manifest>] \
    [--extra-dll <file>] [--crt-aliases]
```

- **What it copies** into `<rootfs>/Windows/System32` (any case, with their
  `.cache2` files): `ntdll`, `kernelbase`, `kernel32`, `msvcrt`, `ucrtbase`,
  `vcruntime140`, `apisetschema`, `user32`, `win32u`, `gdi32`, `advapi32`,
  `sechost`, and what Wine's own console programs import (`ole32`, `combase`,
  `rpcrt4`, `shell32`, `shlwapi`, `shcore`, `iphlpapi`, `dnsapi`, `msvcr90`,
  `newdev`, `setupapi`, `imm32`, `netapi32`, `netutils`, `nsi`, `secur32`,
  `coml2`, `ws2_32`). `imm32` is loaded by user32.
- **`--nls-dir`** also copies the NLS files.
- **`--extra-dll`** copies other files by name, such as the `zlib1.dll` that
  Wine's `user32` imports (from `libz-mingw-w64`).
- **`--crt-aliases`** makes `ucrtbased.dll` and `vcruntime140d.dll` for
  programs built in debug mode. They forward to the release runtimes, and
  `_CrtDbgReport[W]` is code that returns 0.
- **`--expect`** pins the build. Everything is verified before the rootfs is
  touched. The shipped manifest matches Debian trixie `libwine` 10.0~repack-6.
- It writes `<rootfs>/Windows/wine-overlay.json`.

The Wine-mode tests in `test_wine_startup.py` skip, saying why, when
`QL_WINE_ROOTFS` is unset, is not a directory, or has no
`Windows/wine-overlay.json`. `test_wine.sh` has the steps that build the
overlay.

## Wine Mode Coverage

`winecoverage.py --rootfs <stock rootfs> --wine-rootfs <overlay copy> [--corpus <dir>]`
runs each `.exe` of `<rootfs>/bin` in both modes (a subprocess with a timeout).
It prints a table with the state, the instructions executed, the exit code and
the first unimplemented API (shim) or syscall (Wine).

Measured on 2026-12-22, with the Wine 10.0 overlay, on the 9 programs of the
stock rootfs:

| program | shim | Wine |
| --- | --- | --- |
| x8664_hello, cmdln64, x8664_return_main, x8664_file_upx, Fls, argv, x8664_tls, api_set_dll_demo | hello stops at `_initterm`, the `ucrtbase` ones at `_initterm_e` after about 6k instructions, return_main faults at 0 | run to a normal exit |
| x8664_clipboard_test | faults at `0x20a88` | runs through Wine's `user32`: opens the clipboard, finds it empty, closes it, exits with 1 |

- Wine mode runs all 9 programs to completion. The clipboard one exits with 1,
  as it does with an empty clipboard.
- No run stops on a missing syscall any more. `api_set_dll_demo` needed
  `NtNotifyChangeKey`, `NtYieldExecution` and CPU information, all added.
- Shim instruction counts of a few thousand are stubs that returned early, not
  programs that ran.
- The first measurement (4 of 9) had four programs faulting in `ucrtbase`.
  `NtMapViewOfSection` relocated an image that was not at its preferred base,
  and Wine's loader relocated it again. This is fixed.
- Only this corpus was measured, so nothing here says how Wine mode does on
  other programs. A wider corpus gives a longer list of unimplemented syscalls.

## Known Gaps

**Wine mode in general**

- Only Debian's Wine 10.0 build is supported. `setupdi.py` reads an internal
  structure of that build.
- There is no per-DLL fallback to the shims. A DLL that Wine's loader cannot
  find (not in the overlay, for example `user32`) fails the load with
  `STATUS_DLL_NOT_FOUND`. The fallback is the default mode.
- The mode is proven on the 9 programs of the stock rootfs. Other programs will
  meet syscalls without handlers.
- NT synchronization has no alertable waits or APCs, no keyed events, and no
  alert-by-thread-id (which Wine's own locks use).
- Thread creation through Wine's ntdll has been checked structurally only. No
  program here creates a thread.
- There is no driver loading.

**The machine**

- `KUSER_SHARED_DATA`: the clocks (`InterruptTime`, `SystemTime`, the tick
  count) are brought up to date only when a syscall happens. A loop that reads
  `GetTickCount` without making a syscall sees time stand still.
- CPU features are those of Unicorn (no AVX, no XSAVE), and the machine file
  does not choose them.
- The structure in `structs.py` has the Windows 10 layout, with offsets checked
  by assertions. Its `NtSystemRoot` is 16-bit values, not `c_wchar`, which is
  4 bytes on Linux. Assign it with `KUSER_SHARED_DATA.system_root(path)`.

**Networking**

- Not supported: IPv6, raw sockets, out of band data, completion routines and
  ports, `WSAAsyncSelect`, TransmitFile, AcceptEx, `SIO_GET_INTERFACE_LIST`,
  DNS queries (`DnsQuery`), and a listening socket that the host can connect
  to.
- `ipconfig` shows DHCP as disabled whatever the machine file says (Wine's own
  behavior). `netstat` needs the connection tables of `Nsi` and does not work.
  `net` needs more of the services.

**Wine's console programs.** These ran with arguments and gave the right
output: `find`, `findstr`, `fc`, `sort`, `where`, `xcopy`, `reg query` and
`reg add`, `attrib`, `hostname`, `ping`, `ipconfig`, `sc`, and `cmd` for
built-in commands. `whoami` works for the name, `/user` and `/logonid`. Wine's
`/groups` and `/priv` are stubs there and `/upn` fails by design. `regsvr32`
needs a window system.

**Verification and coverage**

- Full Windows verification requires collected system libraries and registry
  fixtures. Linux checks do not substitute for the Windows CI job.
- API coverage is demand-driven and includes stubs. Inspect the target hook
  before claiming support.
- Complete OS snapshots and all guest threading semantics remain unverified.
