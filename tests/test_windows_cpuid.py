#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import struct
import sys
import unittest

sys.path.append("..")

from keystone import Ks, KS_ARCH_X86, KS_MODE_64

from qiling import Qiling
from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
from qiling.os.windows import cpuid
from qiling.os.windows.machine import Cpu

LEAVES = (0, 1, 4, 0xb, 0x80000002, 0x80000003, 0x80000004, 0x40000000)


class CpuidTest(unittest.TestCase):
    """The answers of the CPUID instruction of the processor of the machine"""

    ROOTFS = "../examples/rootfs/x8664_windows"
    DATA = 0x140001000

    @classmethod
    def setUpClass(cls) -> None:
        # a guest that asks, for each leaf, what it is: the four registers are stored one after another
        asm = 'mov rdi, %#x\n' % cls.DATA + ''.join(f'mov eax, {leaf:#x}\nxor ecx, ecx\ncpuid\nmov [rdi], eax\nmov [rdi+4], ebx\nmov [rdi+8], ecx\nmov [rdi+12], edx\nadd rdi, 16\n' for leaf in LEAVES)
        cls.code = bytes(Ks(KS_ARCH_X86, KS_MODE_64).asm(asm)[0])

    def ask(self, cpu: Cpu) -> dict:
        ql = Qiling(code=self.code, rootfs=self.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)
        cpuid.install(ql, cpu)
        ql.run()

        data = bytes(ql.mem.read(self.DATA, 16 * len(LEAVES)))

        return {leaf: struct.unpack('<4I', data[16 * i:16 * i + 16]) for i, leaf in enumerate(LEAVES)}

    def test_the_guest_is_told_the_vendor_the_brand_and_the_signature_of_the_machine(self):
        cpu = Cpu(vendor='AuthenticAMD', brand='AMD Ryzen 7 5800X 8-Core Processor', family=25, model=33, stepping=2, mhz=3800, cores=8, threads=16)
        leaves = self.ask(cpu)

        vendor = struct.pack('<III', leaves[0][1], leaves[0][3], leaves[0][2])
        brand = b''.join(struct.pack('<4I', *leaves[leaf]) for leaf in (0x80000002, 0x80000003, 0x80000004)).rstrip(b'\x00')

        self.assertEqual((vendor, brand), (b'AuthenticAMD', b'AMD Ryzen 7 5800X 8-Core Processor'))

        # family 25 is the extended family 0x0a over 0x0f, model 33 is extended 2 over 1, stepping 2
        self.assertEqual(leaves[1][0], 0x00a20f12)

    def test_no_hypervisor_is_there_and_the_processors_are_counted(self):
        leaves = self.ask(Cpu(cores=4, threads=8))

        # the bit of a hypervisor of the leaf 1 is clear, which Unicorn sets, the number of logical processors is in the bits 23 to 16 of ebx, and the leaves of hypervisors are empty
        self.assertFalse(leaves[1][2] & cpuid.HYPERVISOR_BIT)
        self.assertEqual(leaves[1][1] >> 16 & 0xff, 8)
        self.assertTrue(leaves[1][3] & cpuid.HTT_BIT)
        self.assertEqual(leaves[0x40000000], (0, 0, 0, 0))

        # the cores of the package, less one, in the leaf 4, and the topology in the leaf 0xb
        self.assertEqual(leaves[4][0] >> 26, 3)
        self.assertEqual((leaves[0xb][0], leaves[0xb][1]), (1, 2))

    def test_without_more_threads_than_cores_there_is_no_hyperthreading(self):
        leaves = self.ask(Cpu(cores=4, threads=4))

        self.assertFalse(leaves[1][3] & cpuid.HTT_BIT)
        self.assertEqual(leaves[1][1] >> 16 & 0xff, 4)

    def test_what_the_processor_can_do_is_what_unicorn_can(self):
        # the features are not the machine's to say: they are what the emulator runs
        leaves = self.ask(Cpu(cores=2, threads=2))

        self.assertEqual(leaves[1][3] & ~cpuid.HTT_BIT, cpuid.native(1)[3] & ~cpuid.HTT_BIT)
        self.assertEqual(leaves[1][2], cpuid.native(1)[2] & ~cpuid.HYPERVISOR_BIT)

    def test_the_signature_of_a_family_below_15_has_no_extended_fields(self):
        self.assertEqual(cpuid.signature(6, 158, 10), 0x906ea)
        self.assertEqual(cpuid.signature(15, 4, 3), 0x00000f43)


if __name__ == "__main__":
    unittest.main()
