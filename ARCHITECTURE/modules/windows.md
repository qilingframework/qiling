---
eatmycode_version: "2.1.0"
---

# Windows API Emulation

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing qiling/os/windows/, Win32/NT APIs, handles, registry, fibers or guest thread/process state.

## Responsibility and Status

Owns Win32/NT API emulation, process environment, handles, registry,
clipboard, fibers and guest thread management, in two modes: the default
emulates Win32 APIs with Python hooks (comprehensive Windows behavior is
unverified), and the opt-in **experimental Wine mode** (`[WINE] enabled`) runs
Wine's own DLLs over an NT syscall seam (see Contracts and Wine DLL Overlay).
PE parsing belongs to loaders; UEFI and DOS have separate owners.

## Code Map

| Path / symbol | Role |
| --- | --- |
| [windows.py](../../qiling/os/windows/windows.py): `QlOsWindows` | Process setup, API dispatch and execution |
| [fncc.py](../../qiling/os/windows/fncc.py): `winsdkapi` | API prototype/CC decorator and ENTER/EXIT hooks |
| [dlls/](../../qiling/os/windows/dlls/), [api.py](../../qiling/os/windows/api.py) | DLL hook implementations and exported namespace |
| [handle.py](../../qiling/os/windows/handle.py): `HandleManager`; [registry.py](../../qiling/os/windows/registry.py): `RegistryManager` | Guest object IDs and hive/overlay state |
| [nthandles.py](../../qiling/os/windows/nthandles.py): `register` | NT handle syscalls (`NtClose`, `NtDuplicateObject`, `NtQueryObject`) over `ql.os.handle_manager`; current process only |
| [ntmemory.py](../../qiling/os/windows/ntmemory.py): `NtVirtualMemory`, `memory_of` | NT virtual memory: reserve/commit/decommit/release with per-page protection over `ql.mem`; also keeps the views of sections (`map_view`) |
| [ntfile.py](../../qiling/os/windows/ntfile.py): `NtFile` | `NtCreateFile`, `NtOpenFile`, `NtReadFile`, `NtWriteFile`, `NtQueryInformationFile`, `NtFsControlFile` (`FSCTL_GET_OBJECT_ID` only: an id from device and inode), `NtQueryAttributesFile`, `NtQueryFullAttributesFile`, `NtSetInformationFile` (times, position, end of file, delete on close; not renames), `NtQueryDirectoryFile[Ex]` (directory, full, both, id-both, id-full and names classes; `.` and `..` first, then by name, DOS wildcards, the pattern of the first call kept per handle) over the rootfs (synchronous only; the console handles are devices with no file to query) |
| [ntregistry.py](../../qiling/os/windows/ntregistry.py): `NtKey` | `NtOpenKey`, `NtOpenKeyEx`, `NtNotifyChangeKey` (asynchronous only; stays pending), `NtCreateKey`, `NtQueryValueKey`, `NtSetValueKey`, `NtEnumerateKey`, `NtEnumerateValueKey`, `NtQueryKey` (basic, full, name and cached information; no last write time), `NtDeleteKey` over `RegistryManager` (hives read only, writes go to its overlay) |
| [ntinfo.py](../../qiling/os/windows/ntinfo.py) | The information syscalls ntdll init asks for: `NtQueryVolumeInformationFile` (device, volume, size, full size and attribute information of one fixed 25 GB NTFS volume labelled QILING, whatever the host has), `NtQuerySystemInformation` (basic, CPU and time of day information, UTC time zone), `NtQuerySystemTime`, `NtQueryPerformanceCounter`, `NtQueryInformationToken` and `NtOpenProcessToken[Ex]` (pseudo token handles or an `NtToken` handle: the user SID from the profile, groups (with a logon session), privileges, owner, primary group, type, session, integrity level, elevation: the token of an administrator), `NtQueryInformationProcess` / `NtSetInformationProcess` (basic and image information, debug port, execute flags) |
| [ntconsole.py](../../qiling/os/windows/ntconsole.py) | `NtDeviceIoControlFile` on the standard handles, which are Wine's console driver (condrv) for kernelbase: write (UTF-16 to UTF-8 on the standard stream), read (a line at a time from the standard input, or raw; none left is end of file), get and set mode, screen buffer information (an empty 80x25 console); other ioctls and other devices get `STATUS_NOT_IMPLEMENTED` |
| [vnet.py](../../qiling/os/windows/vnet.py), [netforward.py](../../qiling/os/windows/netforward.py), [ntafd.py](../../qiling/os/windows/ntafd.py), [ntnsi.py](../../qiling/os/windows/ntnsi.py), [ntnsitables.py](../../qiling/os/windows/ntnsitables.py), [wsunix.py](../../qiling/os/windows/wsunix.py) | Network, as far as `ping.exe` and `ipconfig.exe` go: the `\\.\Nsi` device (`NtDevice`, opened through `NtCreateFile`/`NtOpenFile`) answers the ICMP echo ioctl of `IcmpSendEcho`: loopback addresses reply (time 0, TTL 128, the data echoed), others time out (the wait is spent on the thread manager's clock), nothing leaves the emulator; the unix half of `ws2_32` (handles from `NtQueryVirtualMemory` class 1000, calls routed by handle in `unix_call`) has `gethostname` (the profile's computer name) and `gethostbyname` (numeric IPv4, `localhost`, the computer name); `dnsapi`'s unix half has the DNS servers (those of the adapters) and an empty search list. `ntnsitables.py` answers the table requests of `Nsi` (`ENUMERATE_ALL`, `GET_ALL_PARAMETERS`, `GET_PARAMETER`) from the machine's adapters and a loopback: the NDIS interface table, interface index to LUID, and for IPv4 the compartment, addresses, routes and (zero) statistics, so that `GetAdaptersAddresses`/`GetAdaptersInfo` and `ipconfig` work without anything of the host (IPv6 and neighbour tables are empty; connection tables for `netstat` are not there) |
| [scm.py](../../qiling/os/windows/scm.py) | The service control manager for programs that install and start services and drivers: `OpenSCManagerW`, `CreateServiceW`, `OpenServiceW`, `StartServiceW`, `ControlService`, `QueryServiceStatus[Ex]`, `QueryServiceConfigW`, `ChangeServiceConfigW`, `QueryServiceConfig2W` and `ChangeServiceConfig2W` (description, failure actions accepted and not kept), `EnumServicesStatusW` and `Ex` (types, states, resume handle), `DeleteService`, `CloseServiceHandle` replace the real ones (which ask services.exe over RPC) through `WineApiHooks`. A service is its key under `CurrentControlSet\Services` and whether it runs; the services that run at the start of a Wine-mode run come from the machine (`machine.py`); starting one only marks it running (neither the program nor the driver is run), and that mark lasts for the run |
| [setupdi.py](../../qiling/os/windows/setupdi.py) | What Wine's setupapi lacks for a program that enables or disables a device: `SetupDiSetClassInstallParamsW` (a stub that fails in Wine) keeps the parameters per device, and `SetupDiCallClassInstaller` for `DIF_PROPERTYCHANGE` (no default action in Wine) sets or clears `CONFIGFLAG_DISABLED` in `ConfigFlags` of the device under `Enum`, or `CSConfigFlags` of the hardware profile; any other function runs Wine's code. The device is found through Wine 10.0's own `struct device` (`SP_DEVINFO_DATA.Reserved`, then `instanceId` at offset 24), so a different Wine build needs the offsets checked. Only the devices of the machine file exist (`devices`: the instance id is `Enum\<hardware id>\<instance>`) |
| [machine.py](../../qiling/os/windows/machine.py): `Machine` | The made-up data of a Wine-mode run, in sections: `cpu` (vendor, brand, family/model/stepping, MHz, cores, threads), `memory`, `bios` (firmware, system and board names), `os` (the version in the registry), `volume`, `devices` (class, name, hardware id), `adapters` (name, description, MAC, IPv4 address, prefix, gateway, DNS, DHCP, speed), `hosts` (names that resolve), `services` and `add_services`, `registry`, `environment`. The defaults are a plain desktop of invented names, not a recording of any machine. A JSON file named by `[WINE] machine_file` changes them (see [wine-machine.example.json](../../examples/scripts/wine-machine.example.json)); an entry that the file does not know, or a value that is not valid, is an error that says where, raised when the process is created |
| [hardware.py](../../qiling/os/windows/hardware.py), [cpuid.py](../../qiling/os/windows/cpuid.py), [smbios.py](../../qiling/os/windows/smbios.py) | What the machine looks like: `hardware` makes the registry values (`HARDWARE\DESCRIPTION\System\CentralProcessor`, `BIOS`, `CurrentVersion`, `Enum\...`, `Control\Class`, `DEVICEMAP\Scsi`, `Services\disk\Enum`) where the hives lack them, and the processor variables of the environment; `cpuid` answers the CPUID instruction (vendor, brand, signature, logical processors, no hypervisor bit; the features are those of Unicorn, which is what runs); `smbios` builds the SMBIOS table (BIOS, system, board, processor, memory) that `NtQuerySystemInformation(SystemFirmwareTableInformation)` gives for `RSMB`. `ntinfo` reads the machine for the system, performance and processor information, the volume and the affinity; `WineStartup.init_shared_data` writes the version, the features and the pages of memory in KUSER_SHARED_DATA at the Windows 10 offsets |
| [ntuser.py](../../qiling/os/windows/ntuser.py): `NtClipboard` | win32u's syscalls (`NtUser*`, numbered by the stubs of `win32u.dll` once it is mapped): `NtUserInitializeClientPfnArrays`, the process clipboard (`NtUserOpenClipboard`, `Close`, `Empty`, `Count`, `IsClipboardFormatAvailable`, `SetClipboardData`, `GetClipboardData`: formats, data and the handle the program gave, one open thread) and `NtUserGetSystemDpiForProcess`; results that are handles use `Wide` |
| [ntthread.py](../../qiling/os/windows/ntthread.py) | `NtGetNextThread`, `NtCreateThreadEx` (through a factory given to `register`), `NtYieldExecution`, `NtTerminateThread`, `NtTerminateProcess` (no process: the other threads; the current one: stops with the exit code), `NtSuspendThread`, `NtResumeThread`, `NtQueryInformationThread` (basic, last thread, suspend count) over the `QlWindowsThread` objects of `ql.os.thread_manager` |
| [ntsync.py](../../qiling/os/windows/ntsync.py): `NtEvent`, `NtMutant`, `NtWait` | `NtCreateEvent`, `NtSetEvent`, `NtResetEvent`, `NtClearEvent`, `NtPulseEvent`, `NtCreateMutant`, `NtReleaseMutant`, `NtCreateSemaphore`, `NtReleaseSemaphore`, `NtOpenEvent`, `NtOpenMutant`, `NtOpenSemaphore` (objects can have names: one flat table, below `\BaseNamedObjects` and the other directories that `NtOpenDirectoryObject` opens), `NtOpenSection` (named sections do not exist), `NtWaitForSingleObject`, `NtWaitForMultipleObjects`, `NtDelayExecution`; waits block the thread in the cooperative scheduler |
| [ntlocale.py](../../qiling/os/windows/ntlocale.py) | Locale: `NtInitializeNlsFiles`, `NtGetNlsSectionPtr` (case map, code pages, normalization, sort keys; each file mapped once, read only), default locale and UI language queries from the profile; tables come from `[WINE] nlsdir` (default `System32`) |
| [ntsection.py](../../qiling/os/windows/ntsection.py): `NtSection` | `NtCreateSection`, `NtMapViewOfSection`, `NtUnmapViewOfSection`, `NtQuerySection` (basic, image information): PE images (not relocated, `STATUS_IMAGE_NOT_AT_BASE` tells Wine's loader to do it; per-section protection, registered in `ql.loader.images`) and file/anonymous data |
| [winehooks.py](../../qiling/os/windows/winehooks.py): `WineApiHooks` | `ql.os.set_api(name, ...)` in Wine mode: address hooks on the exports (by name, not forwarders) of every DLL as it is mapped; CALL replaces the function, ENTER/EXIT watch it (empty `params`) |
| [wine_startup.py](../../qiling/os/windows/wine_startup.py): `WineStartup`, `unix_call`, `nt_continue` | Experimental Wine mode: plays Wine's unix-side ntdll (publishes ntdll's dispatcher slots, answers its 8 unix calls, builds process parameters and the start CONTEXT, starts `LdrInitializeThunk`) |
| [winecoverage.py](../../examples/scripts/winecoverage.py) | Runs a corpus in shim and Wine mode and tabulates how far each gets (see Wine Mode Coverage) |
| [winecollector.py](../../examples/scripts/winecollector.py), [wine-10.0-debian.json](../../examples/scripts/wine-10.0-debian.json) | Overlay Wine's builtin x86-64 PE DLLs onto a rootfs copy; pinned SHA-256 manifest for Debian `libwine` 10.0~repack-6 |
| [ntsyscall.py](../../qiling/os/windows/ntsyscall.py): `NtSyscallDispatcher`, `NtSyscallTable`, `PythonBackend` | NT syscall seam: decodes syscall number/arguments, dispatches to a backend, returns NTSTATUS in rax; enabled per run with `QlOsWindows.enable_nt_syscalls` |
| [thread.py](../../qiling/os/windows/thread.py): `QlWindowsThread`, `QlWindowsThreadManagement` | Cooperative scheduler: round robin on a code hook, waits, suspend counts, `leave()` to switch threads from inside a syscall |
| [fiber.py](../../qiling/os/windows/fiber.py), [structs.py](../../qiling/os/windows/structs.py), [wdk_const.py](../../qiling/os/windows/wdk_const.py) | Fibers, guest layouts and driver constants |
| [test_pe.py](../../tests/test_pe.py), [test_pe_sys.py](../../tests/test_pe_sys.py), [test_peshellcode.py](../../tests/test_peshellcode.py), [tests/](../../tests/) `test_windows*.py`; [examples/src/windows/](../../examples/src/windows/) | User/kernel/shellcode and C/C++ fixtures |

## Local Conventions

Use the [root baseline](../../ARCHITECTURE.md#code-conventions).
`hook_<API>` functions use `@winsdkapi(cc=..., params=...)`, then receive
`(ql, address, params)` via the wrapper. Preserve Windows API capitalization,
A/W variants and target-width typedefs. Extend the owning DLL file/API export
path; the SDK stub helper is owned by extensions and is not an authoritative
implementation. No universal Windows fixture compiler version is declared.

## Contracts and Invariants

- `hook_winapi` recognizes addresses in loader `import_symbols`, resolves
  names/ordinals and user CALL hooks, then built-in hooks. Missing APIs warn
  or fail under `debug_stop`; implementation exceptions become
  `QlErrorSyscallError` (`windows.py`).
- `winsdkapi` selects calling convention and delegates decoding, ENTER/EXIT
  hooks and unwind to shared OS/fcall. Stack cleanup and return width must
  match x86 versus x64; API success/error conventions remain API-specific.
- Handles are guest identities around host/Python objects, not native
  Windows handles. Registry hives come from rootfs; the manager persists
  its overlay after normal `run()` completion. Maintain host-file/path
  boundaries when adding APIs.
- The NT syscall seam (`ntsyscall.py`) is the extension point for real
  Windows DLLs. `NtSyscallDispatcher(table, backend)` is called with `ql`
  from a guest `syscall` hook, decodes arguments per the Windows x64
  convention (r10, rdx, r8, r9, then stack at rsp+0x28), calls
  `backend.dispatch(ql, number, name, args)` and writes the 32-bit NTSTATUS to
  rax. Unimplemented or unknown syscalls log and return
  `STATUS_NOT_IMPLEMENTED`. Backends are interchangeable; `PythonBackend` is
  the in-process one. `ql.os.enable_nt_syscalls(table, backend=None)` hooks the
  x64 `syscall` instruction (x86 guests are rejected, double enabling raises)
  and returns the dispatcher; without that call nothing is intercepted and
  existing API emulation is unchanged.
- NT handle syscalls treat `HandleManager.predefined` (standard streams,
  registry roots) as non-kernel handles: `NtClose` and `NtDuplicateObject`
  reject them with `STATUS_INVALID_HANDLE` and never remove them. Pseudo
  handles -1..-6 are accepted by `NtClose` and ignored. `NtQueryObject` uses the
  real class numbers (basic 0, name 1), unlike `ObjectBasicInformation` in
  `const.py`, which the older `ZwQueryObject` shim depends on.
- NT memory (`ntmemory.py`) is its own model, separate from the heap-based
  `VirtualAlloc` shim: an allocation is mapped with no access and split in runs
  of reserved or committed pages; reserved pages report `Protect = 0`. Memory
  that other code mapped (images, stacks, TEB) can be queried and re-protected
  but not freed (`STATUS_UNABLE_TO_FREE_VM`), and views of sections are removed
  with `NtUnmapViewOfSection`, not `NtFreeVirtualMemory`. `ZeroBits` and
  top-down allocation are ignored. A section view of a file is a private copy
  taken at map time. File syscalls resolve names through `ql.os.path` (rootfs
  containment, case-insensitive); only `\\??\\`/`\\DosDevices\\` names and
  directory-relative opens are supported, and standard stream handles are not
  readable or writable through them yet.
- NT registry syscalls support the `\\Registry\\Machine` and
  `\\Registry\\User\\<sid>` trees (every sid is the current user). Names are
  case-insensitive; keys created and values set go to the `RegConf` overlay and
  are saved at the end of the run, binary values as hex text since json cannot
  hold bytes. Keys of the hive files cannot be deleted (`STATUS_ACCESS_DENIED`).
  `RegistryManager` gained `key_exists`, `subkey_names` and `values` for this.
- Wine mode (`[WINE] enabled = true` in the profile, off by default;
  needs the DLL overlay below) maps only Wine's `ntdll` natively
  (`load_dll(..., native=True)`: exports are not intercepted, imports are not
  resolved, no `DllMain`) and starts the process in `LdrInitializeThunk` through
  `WineStartup`. Wine's ntdll then loads every other DLL itself with syscalls
  (`ql.loader.images` lists them as sections are mapped; its own PEB/LDR lists
  are the ones the guest sees). With the overlay, `x8664_hello.exe` loads
  `kernel32`, `kernelbase` and `msvcrt`, runs and prints through Wine's msvcrt
  (`NtWriteFile` on the standard handles) and exits with `NtTerminateProcess`.
  Syscalls are traced in `WineStartup.trace`; without a handler the first one
  stops the run and is kept in `WineStartup.blocker`. x64 only. Details of the
  startup: the main stack is at least the image's `SizeOfStackReserve` (ntdll
  clears 0xf0000 bytes of stack below the start CONTEXT, which sits at the top
  of the stack as for any thread); the loader reserves the full Wine TEB
  (`TEB_SIZE`) so its fields do not overlap the PEB; `PEB->ApiSetMap` is the
  `.apiset` section of the overlay's `apisetschema.dll` (`init_apiset`);
  `RTL_USER_PROCESS_PARAMETERS` carries handles of the standard streams
  (`NtStandardStream`: the current `ql.os.stdin/stdout/stderr`, looked up at each
  use, never closed); `init_teb` sets the TEB fields Wine's unix side owns (self,
  PEB, stack, activation context stack, static unicode string, client id);
  `create_thread` makes a thread the way the unix side does (TEB and stack from
  the NT memory, start context on its stack, starts in `LdrInitializeThunk`; it
  is checked structurally, not run through ntdll). A run that ends normally
  saves the registry overlay (`<rootfs>/registry/<exe>_diff.json`), so keys made
  by one run are found by the next. `init_registry` adds the values wineboot would have put in a prefix and that the DLLs need (the name of the computer, from the profile) unless the hives have them. The process environment is that of a Windows session (`Path`, `PATHEXT`, `ComSpec`, `USERPROFILE`, `TEMP`... from the profile, and `WINEUSERNAME`, which Wine's unix half adds and `GetUserNameW` reads): programs and the C runtime look for them. NT allocations and section views are never given addresses below 64 KB (`LOWEST_USER_ADDRESS`), so that a null pointer is never a valid one. The system time zone is UTC.
  `NtSyscallDispatcher` compensates `rip` for unicorn skipping the 2-byte
  `syscall` after the hook, so a handler may set `rip` as it means it; a handler
  that returns no status (every register set) is always compensated, even if it
  lands on the same address.
- API hooks in Wine mode (`winehooks.py`, and `scm.py` for the functions that the emulator answers itself): ntsection (and `prepare` for ntdll) tell
  `ql.os.nt_image_listeners` about the named, non-forwarded exports of each image
  that is mapped, and `WineApiHooks` puts address hooks on those that
  `ql.os.user_defined_api` names, so `set_api` must come before the run. CALL
  handlers get the shim signature `(ql, address, name)` (a `winsdkapi` one reads
  its parameters and returns by itself); ENTER and EXIT cannot know the
  prototype (empty `params`, the return value of EXIT is rax). Two live
  calls of one function share their EXIT hooks. `[WINE] trace_syscalls = true`
  (or `dispatcher.trace`) logs each syscall with its name, first four
  arguments and status at info level.
- Threads (`thread.py`, `ntthread.py`, `ntsync.py`): one thread runs at a time and
  every `QlWindowsThread` carries its registers, including `gsbase`, which is the
  address of its TEB; threads made by NT syscalls have a TEB of their own, the
  threads of the API emulation share the one of the loader. A thread is
  scheduled when `is_runnable()`: running, not waiting for a thread of the
  older `waitforthreads` list, not suspended (`suspend_count`) and with no wait
  that is still on. A syscall that cannot go on (wait, self suspend, terminate)
  calls `thread_manager.leave()`, which saves the thread to resume after the
  `syscall` instruction with the status of the syscall, restores another and
  returns None, which makes the dispatcher compensate `rip` even if the other
  thread was at the same address. Objects that signal (`NtEvent`, `NtMutant`,
  threads) complete the waits of other threads at once (`wake_waiters`), a wait
  that is satisfied takes the object (a synchronization event is cleared, a
  mutant owned). Time is the clock of the thread manager (host monotonic time
  plus a skew): when no thread can run, the clock goes forward to the first
  deadline instead of the emulator sleeping, and when there is none the
  emulation stops with an error (deadlock). A mutant that its thread leaves
  owned is abandoned when the thread terminates; the last thread to terminate
  stops the emulation. `ntthread.register(backend, factory)` takes the function
  that makes a thread, because stacks and TEBs depend on how the process was
  started. Thread ids start at 1.
- Process PEB/TEB, segment bases and thread contexts couple this module to
  PE initialization and architecture utilities. Base OS save/restore does
  not capture the entire Windows environment.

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
| NT syscall handler | Register on `PythonBackend` by syscall name; table numbers are per DLL build | `tests/test_windows_ntsyscall.py`; arg decoding is x64 only |
| Thread, wait or scheduler change | `thread.py`, `ntthread.py`, `ntsync.py`; the shim threads (`CreateThread`) use the same scheduler | `tests/test_windows_ntsync.py`, `tests/test_windows_ntthread.py` (two-thread handshake in guest code) |
| Driver API or shellcode | WDK structures, loader path and CC | `test_pe_sys.py` or `test_peshellcode.py`; loader/arch owners |

## Verification

From `tests/`, default mode: `python -m unittest test_pe.PETest.test_pe_win_x86_hello test_pe.PETest.test_pe_win_x8664_hello`
(both pass on the current rootfs); the whole `test_pe` has 25 tests, of which
`test_pe_win_x8664_clipboard` errors (also on a clean checkout). Windows CI uses
`test_pe.bat` after collecting system libraries, see [tooling](cli-build.md).
NT seam and Wine mode: `QL_WINE_ROOTFS=<overlay rootfs> ./test_wine.sh` (see Wine
DLL Overlay); 220 tests pass with the overlay, and without it the Wine-DLL tests
skip with their reason.

## Wine DLL Overlay

Wine's PE DLLs are not shipped (LGPL, large). `winecollector.py --wine-dir <dir
holding x86_64-windows> --rootfs <rootfs copy> --wine-version <v> [--nls-dir
<dir of the *.nls files>] [--expect <manifest>]` replaces `ntdll`, `kernelbase`,
`kernel32`, `msvcrt`, `ucrtbase`, `vcruntime140`, `apisetschema`, `user32`, `win32u`, `gdi32`, `advapi32`, `sechost` and what Wine's own console programs import (`ole32`, `combase`, `rpcrt4`, `shell32`, `shlwapi`, `shcore`, `iphlpapi`, `dnsapi`, `msvcr90`, `newdev`, `setupapi`, `imm32` (user32 loads it), `netapi32`, `netutils`, `nsi`, `secur32`, `coml2`, `ws2_32`) (and copies the nls files; `--extra-dll` copies other files by name, such as the `zlib1.dll` that Wine's `user32` imports and `libz-mingw-w64` has; `--crt-aliases` makes `ucrtbased.dll` and `vcruntime140d.dll`, forwarders to the release runtimes, for programs built in debug mode, with `_CrtDbgReport[W]` as code that returns 0) in `<rootfs>/Windows/System32` (any case, plus their `.cache2` files) and writes
`<rootfs>/Windows/wine-overlay.json`. It verifies everything before touching
the rootfs. Apply it to a **copy** of `examples/rootfs/x8664_windows`, never the
shared fixture checkout, so the overlay stays out of git. `--expect` pins the
build; the shipped manifest matches Debian trixie `libwine` 10.0~repack-6.
Tests: `QL_WINE_ROOTFS=<rootfs copy with the overlay> ./test_wine.sh` from
`tests/` runs every NT and Wine test (`test_wine.sh` has the steps that build the
overlay). The Wine-mode tests in `test_wine_startup.py` skip, saying why, when
`QL_WINE_ROOTFS` is unset, not a directory or has no `Windows/wine-overlay.json`;
the seam, handle, syscall and `test_winecollector` tests need no Wine DLLs and
always run. CI does not run the Wine tests: the DLLs are not in the repository,
so a job would have to fetch `libwine` and run `winecollector.py` first. Run tests from `tests/` with `PYTHONPATH=..`, or
an installed `qiling` shadows the checkout.

## Wine Mode Coverage

`examples/scripts/winecoverage.py --rootfs <stock rootfs> --wine-rootfs <overlay copy> [--corpus <dir>]` runs each `.exe` of
`<rootfs>/bin` in both modes (subprocess, timeout) and prints a table: state, instructions executed, exit code and the first
unimplemented API (shim) or syscall (Wine). Measured on 2026-12-22, Wine 10.0 overlay, the 9 programs of the stock rootfs:

| program | shim | Wine |
| --- | --- | --- |
| x8664_hello, cmdln64, x8664_return_main, x8664_file_upx, Fls, argv, x8664_tls, api_set_dll_demo | hello stops at `_initterm`, the `ucrtbase` ones at `_initterm_e` after ~6k instructions, return_main faults at 0 | run to a normal exit |
| x8664_clipboard_test | faults at `0x20a88` | runs through Wine's `user32`: opens the clipboard, finds it empty, closes it, exits 1 (an empty clipboard of a new process) |

So Wine mode runs all 9 programs to completion (the clipboard one ends with exit code 1, as it does with an empty clipboard), and no run stops on a missing
syscall any more (`api_set_dll_demo` needed `NtNotifyChangeKey`, `NtYieldExecution` and CPU information, all added). Shim instruction counts of a few
thousand are stubs that returned early, not programs that ran. The first measurement of this table (4 of 9) had four programs
faulting in `ucrtbase`: `NtMapViewOfSection` relocated an image that was not at its preferred base and Wine's loader relocated it
again, so its pointers were wrong (fixed; `ntsection.py` leaves the image as in the file). Only this corpus was measured, so
nothing here says how Wine mode does on other programs. The script reports the first unimplemented syscall of a run, so a wider
corpus gives a longer list.

## Known Gaps

KUSER_SHARED_DATA is only partly right: Wine mode writes the version, the features, the memory and the clocks (`InterruptTime`, `SystemTime`, the tick count, in
the layout of Windows 10) at their offsets, but the clocks are brought up to date only when a syscall happens, so a loop that reads `GetTickCount` and makes no
syscall sees time stand still. The `KUSER_SHARED_DATA` struct of `structs.py` (which the loader of the shims fills in) has the layout of Windows 10 with offsets
checked by assertions; its `NtSystemRoot` is 16 bit values, not `c_wchar`, which is 4 bytes on Linux (use `KUSER_SHARED_DATA.system_root(path)` to assign it). The machine's CPU features are those of Unicorn (no AVX, no XSAVE): the file does not
choose them, since a feature that the emulator cannot run would crash the program that trusts it.
Sockets work in Wine mode over a network that exists only inside the emulator (`vnet.py`, `ntafd.py`): Wine's `ws2_32` opens `\\Device\\Afd` and its ioctls (create, bind,
listen, accept, connect, send/receive messages, shutdown, names, select/poll, `WSAEventSelect`, options, non-blocking mode) are answered by Python sockets of the
process, so a server thread and a client thread can talk over the loopback and the machine's own addresses, and a made-up server (`ql.os.network.add_server`, a
`vnet.Server` or a function) can play the other end for a program that expects one; a request that waits (data, accept, a ready socket) stays pending until the
socket changes or the clock of the thread manager reaches its timeout (`add_timer`). A connection to any other address times out after 21 s of the virtual clock, a
datagram to one is lost, and what a run tried to reach is in `ql.os.network.events`. Names resolve by `getaddrinfo`, `gethostbyname`, `gethostbyaddr` and
`getnameinfo` from the machine (`localhost`, its own name, `hosts` of the machine file). Made-up servers can be declared in the machine file (`servers`: address, port, protocol, greeting, reply, echo) or with `add_server`.
Nothing reaches the host unless the profile says so: `[WINE] network_allow` (netforward.py, empty by default, deny everything) is a list of `[tcp:|udp:]address[/prefix][:port]`
rules, and a connection or datagram to an allowed destination is made by the host (and logged as a warning), after the made-up servers and before the made-up
timeout; names are never resolved by the host, and when every thread waits the emulator waits (up to a second at a time) for the host's sockets (`idle_hooks` of
the thread manager). Not supported: IPv6, raw sockets, out of band data, completion
routines and ports, `WSAAsyncSelect`, TransmitFile, AcceptEx, `SIO_GET_INTERFACE_LIST`, DNS queries (`DnsQuery`), a listening socket that the host can connect to. `ping` of IPv4 addresses and names works (simulated, nothing is sent: loopback answers, the rest times out). `ipconfig` lists the adapters of the machine file (see `ntnsitables.py`; Wine's
`ipconfig` shows DHCP as disabled whatever the file says); `netstat` needs the connection tables of `Nsi` and `net` more of the services, and neither works. Wine's own console programs that were run with arguments and gave the right output: `find`, `findstr`, `fc`, `sort`, `where`, `xcopy`, `reg query` and `reg add`, `attrib`, `hostname`, and `cmd` for built-in commands. `whoami` (name, `/user`, `/logonid`; Wine's `/groups` and `/priv` are stubs, `/upn` fails there by design); `regsvr32` needs a window system.
NT synchronization has no alertable waits and APCs, keyed events or alert-by-thread-id (which
Wine's own locks use); thread creation through Wine's ntdll has not been run
beyond the structure of the thread (no program here creates one). Wine mode has
**no per-DLL fallback to the shims**: a DLL that Wine's loader cannot find (not in
the overlay, e.g. `user32`) fails the load with `STATUS_DLL_NOT_FOUND`; the
fallback is the default mode. It is proven on the 9 programs of the stock
rootfs (see Wine Mode Coverage); others will meet syscalls without handlers.
Full Windows verification requires collected system libraries and registry
fixtures; Linux checks do not substitute for the Windows CI job. API
coverage is demand-driven and includes stubs; inspect the target hook before
claiming support. Complete OS snapshots and all guest threading semantics
remain unverified.
