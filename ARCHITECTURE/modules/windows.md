---
eatmycode_version: "2.1.0"
---

# Windows API Emulation

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing qiling/os/windows/, Win32/NT APIs, handles, registry, fibers or guest thread/process state.

## Responsibility and Status

Owns Win32/NT API emulation, process environment, handles, registry,
clipboard, fibers and guest thread management. **In progress:** source is
implemented but PE hello verification is blocked by missing registry
fixtures; comprehensive Windows behavior is unverified. PE parsing belongs
to loaders; UEFI and DOS have separate owners.

## Code Map

| Path / symbol | Role |
| --- | --- |
| [windows.py](../../qiling/os/windows/windows.py): `QlOsWindows` | Process setup, API dispatch and execution |
| [fncc.py](../../qiling/os/windows/fncc.py): `winsdkapi` | API prototype/CC decorator and ENTER/EXIT hooks |
| [dlls/](../../qiling/os/windows/dlls/), [api.py](../../qiling/os/windows/api.py) | DLL hook implementations and exported namespace |
| [handle.py](../../qiling/os/windows/handle.py): `HandleManager`; [registry.py](../../qiling/os/windows/registry.py): `RegistryManager` | Guest object IDs and hive/overlay state |
| [nthandles.py](../../qiling/os/windows/nthandles.py): `register` | NT handle syscalls (`NtClose`, `NtDuplicateObject`, `NtQueryObject`) over `ql.os.handle_manager`; current process only |
| [ntmemory.py](../../qiling/os/windows/ntmemory.py): `NtVirtualMemory`, `memory_of` | NT virtual memory: reserve/commit/decommit/release with per-page protection over `ql.mem`; also keeps the views of sections (`map_view`) |
| [ntfile.py](../../qiling/os/windows/ntfile.py): `NtFile` | `NtCreateFile`, `NtOpenFile`, `NtReadFile`, `NtWriteFile`, `NtQueryInformationFile`, `NtFsControlFile` (`FSCTL_GET_OBJECT_ID` only: an id from device and inode) over the rootfs (synchronous only) |
| [ntregistry.py](../../qiling/os/windows/ntregistry.py): `NtKey` | `NtOpenKey`, `NtCreateKey`, `NtQueryValueKey`, `NtSetValueKey`, `NtEnumerateKey`, `NtEnumerateValueKey`, `NtDeleteKey` over `RegistryManager` (hives read only, writes go to its overlay) |
| [ntinfo.py](../../qiling/os/windows/ntinfo.py) | The information syscalls ntdll init asks for: `NtQueryVolumeInformationFile` (device information), `NtQuerySystemInformation`, `NtQueryInformationToken` (pseudo token handles: user SID from the profile, elevation), `NtQueryInformationProcess` / `NtSetInformationProcess` (image information, debug port, execute flags) |
| [ntlocale.py](../../qiling/os/windows/ntlocale.py) | Locale: `NtInitializeNlsFiles`, `NtGetNlsSectionPtr` (case map, code pages, normalization, sort keys; each file mapped once, read only), default locale and UI language queries from the profile; tables come from `[WINE] nlsdir` (default `System32`) |
| [ntsection.py](../../qiling/os/windows/ntsection.py): `NtSection` | `NtCreateSection`, `NtMapViewOfSection`, `NtUnmapViewOfSection`, `NtQuerySection` (basic, image information): PE images (relocated, per-section protection, registered in `ql.loader.images`) and file/anonymous data |
| [wine_startup.py](../../qiling/os/windows/wine_startup.py): `WineStartup`, `unix_call`, `nt_continue` | Experimental Wine mode: plays Wine's unix-side ntdll (publishes ntdll's dispatcher slots, answers its 8 unix calls, builds process parameters and the start CONTEXT, starts `LdrInitializeThunk`) |
| [winecollector.py](../../examples/scripts/winecollector.py), [wine-10.0-debian.json](../../examples/scripts/wine-10.0-debian.json) | Overlay Wine's builtin x86-64 PE DLLs onto a rootfs copy; pinned SHA-256 manifest for Debian `libwine` 10.0~repack-6 |
| [ntsyscall.py](../../qiling/os/windows/ntsyscall.py): `NtSyscallDispatcher`, `NtSyscallTable`, `PythonBackend` | NT syscall seam: decodes syscall number/arguments, dispatches to a backend, returns NTSTATUS in rax; enabled per run with `QlOsWindows.enable_nt_syscalls` |
| [thread.py](../../qiling/os/windows/thread.py), [fiber.py](../../qiling/os/windows/fiber.py), [structs.py](../../qiling/os/windows/structs.py), [wdk_const.py](../../qiling/os/windows/wdk_const.py) | Scheduling, guest layouts and driver constants |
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
  `WineStartup`. Wine's ntdll then loads every other DLL itself with syscalls,
  so a backend (not yet written) must map PE images. Syscalls are traced in
  `WineStartup.trace`; without a handler the first one stops the run and is kept
  in `WineStartup.blocker`. As of the Wine 10.0 overlay, init gets through heap
  creation, process-parameter parsing, registry settings, the token and the
  process image information, then maps `kernel32.dll` and `kernelbase.dll` with
  its own loader (sections, protections), sets up the locale from the nls
  tables of the overlay and stops at `NtGetNextThread`. x64 only.
  `WineStartup.init_teb` sets the TEB fields Wine's unix side owns (activation
  context stack, static unicode string, client id).
  `NtSyscallDispatcher` compensates `rip` for unicorn skipping the 2-byte
  `syscall` after the hook, so a handler may set `rip` as it means it.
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
| Driver API or shellcode | WDK structures, loader path and CC | `test_pe_sys.py` or `test_peshellcode.py`; loader/arch owners |

## Verification

From `tests/`: `python -m unittest test_pe.PETest.test_pe_win_x86_hello test_pe.PETest.test_pe_win_x8664_hello`.
Both were attempted and failed before emulation because the matching rootfs
`Windows/registry` directory is absent (`registry.py`). These are blocked
checks, not passing evidence. With complete system libraries/registry
fixtures, use the matching Windows scripts and `test_pe.bat` under its
Windows CI prerequisites. See [tooling](cli-build.md) for fixture preparation.

## Wine DLL Overlay

Wine's PE DLLs are not shipped (LGPL, large). `winecollector.py --wine-dir <dir
holding x86_64-windows> --rootfs <rootfs copy> --wine-version <v> [--nls-dir
<dir of the *.nls files>] [--expect <manifest>]` replaces `ntdll`, `kernelbase` and
`kernel32` (and copies the nls files) in `<rootfs>/Windows/System32` (any case, plus their `.cache2` files) and writes
`<rootfs>/Windows/wine-overlay.json`. It verifies everything before touching
the rootfs. Apply it to a **copy** of `examples/rootfs/x8664_windows`, never the
shared fixture checkout, so the overlay stays out of git. `--expect` pins the
build; the shipped manifest matches Debian trixie `libwine` 10.0~repack-6.
Tests: `python -m unittest test_winecollector` from `tests/`; the Wine-mode
tests in `test_wine_startup.py` need `QL_WINE_ROOTFS` set to a rootfs copy with
the overlay and skip otherwise. Run tests from `tests/` with `PYTHONPATH=..`, or
an installed `qiling` shadows the checkout.

## Known Gaps

Full Windows verification requires collected system libraries and registry
fixtures; Linux checks do not substitute for the Windows CI job. API
coverage is demand-driven and includes stubs; inspect the target hook before
claiming support. Complete OS snapshots and all guest threading semantics
remain unverified.
