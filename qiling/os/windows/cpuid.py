#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""The answers of the CPUID instruction, for the processor that the machine says it has.

Unicorn answers with the processor of QEMU: a Haswell with a brand string of "Intel Core Processor (...)", and the bit that says that a
hypervisor is present. A program that asks the processor what it is would know that it is not on a machine. The vendor, the brand, the
family, model and stepping, the number of processors and the hypervisor bit are the machine's here; what the processor can do (the feature
bits, the cache, the extended leaves) is what Unicorn reports, since it is what the emulator can do, minus the hypervisor bit.

Every leaf is answered here, because Unicorn does not run the instruction when a hook handles it: what is not set is what Unicorn gave when
the hook was made (see `native`), and the leaves of hypervisors, which a real processor does not have, are zeros.
"""

from typing import Callable, Dict, Tuple

from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import UC_X86_INS_CPUID, UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_RIP

from qiling import Qiling

HYPERVISOR_BIT = 1 << 31       # CPUID.1:ECX
HTT_BIT = 1 << 28              # CPUID.1:EDX

_native_cache: Dict[Tuple[int, int], Tuple[int, int, int, int]] = {}


def native(leaf: int, subleaf: int = 0) -> Tuple[int, int, int, int]:
    """What the CPUID instruction of Unicorn gives for a leaf, as (eax, ebx, ecx, edx)"""

    key = (leaf, subleaf)

    if key not in _native_cache:
        uc = Uc(UC_ARCH_X86, UC_MODE_64)
        uc.mem_map(0x1000, 0x1000)
        uc.mem_write(0x1000, b'\x0f\xa2')                    # cpuid
        uc.reg_write(UC_X86_REG_EAX, leaf)
        uc.reg_write(UC_X86_REG_ECX, subleaf)
        uc.emu_start(0x1000, 0x1002)

        _native_cache[key] = tuple(uc.reg_read(reg) for reg in (UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX))

    return _native_cache[key]


def signature(family: int, model: int, stepping: int) -> int:
    """CPUID.1:EAX of a processor: the extended family and model are what do not fit in four bits"""

    base_family = min(family, 0xf)
    extended_family = family - 0xf if family >= 0xf else 0

    return (extended_family << 20) | ((model >> 4) << 16) | (base_family << 8) | ((model & 0xf) << 4) | stepping


def _text(text: str, size: int, offset: int = 0) -> Tuple[int, int, int, int]:
    """Four registers worth of a text, padded with nulls"""

    data = text.encode('ascii', 'replace')[:size].ljust(size, b'\x00')[offset:offset + 16]

    return tuple(int.from_bytes(data[i:i + 4], 'little') for i in range(0, 16, 4))


def answer(cpu, leaf: int, subleaf: int) -> Tuple[int, int, int, int]:
    """The registers (eax, ebx, ecx, edx) that the processor of the machine gives for a leaf"""

    if leaf == 0:
        eax = native(0)[0]
        vendor = _text(cpu.vendor, 12)

        # the vendor goes in ebx, edx, ecx
        return eax, vendor[0], vendor[2], vendor[1]

    if leaf == 1:
        eax, ebx, ecx, edx = native(1)

        # the initial APIC id is of the first processor, the number of logical processors is the machine's
        ebx = (ebx & 0x0000ff00) | (min(cpu.threads, 255) << 16)
        edx = (edx | HTT_BIT) if cpu.threads > cpu.cores else (edx & ~HTT_BIT)

        return signature(cpu.family, cpu.model, cpu.stepping), ebx, ecx & ~HYPERVISOR_BIT, edx

    if leaf == 4:
        eax, ebx, ecx, edx = native(4, subleaf)

        # the number of cores of the package, less one, is in the bits 31 to 26
        return (eax & 0x03ffffff) | ((cpu.cores - 1) << 26) if eax & 0x1f else eax, ebx, ecx, edx

    if leaf == 0xb:
        # the topology: a core has `threads / cores` processors, a package has all of them
        per_core = max(cpu.threads // cpu.cores, 1)

        if subleaf == 0:
            return (per_core - 1).bit_length(), per_core, 0x100, 0

        if subleaf == 1:
            return (cpu.threads - 1).bit_length(), cpu.threads, 0x201, 0

        return 0, 0, subleaf, 0

    if leaf in (0x80000002, 0x80000003, 0x80000004):
        return _text(cpu.brand, 48, 16 * (leaf - 0x80000002))

    # the leaves of a hypervisor are not there on a processor that has none
    if 0x40000000 <= leaf <= 0x400000ff:
        return 0, 0, 0, 0

    return native(leaf, subleaf)


def install(ql: Qiling, cpu) -> None:
    """Answer the CPUID instruction of the guest as the processor of the machine does"""

    def handler(ql: Qiling) -> tuple:
        regs = ql.arch.regs
        regs.eax, regs.ebx, regs.ecx, regs.edx = answer(cpu, regs.eax, regs.ecx)

        # Qiling passes the second value of the pair to Unicorn, for which true is that the instruction is done: nothing is left for it to do
        return 0, 1

    ql.hook_insn(handler, UC_X86_INS_CPUID)
