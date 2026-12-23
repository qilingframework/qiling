#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import struct
import sys
import unittest

sys.path.append("..")

from qiling import Qiling
from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
from qiling.os.windows.const import REG_TYPES
from qiling.os.windows.setupdi import (
    DICS_DISABLE, DICS_ENABLE, DICS_FLAG_CONFIGSPECIFIC, DICS_FLAG_GLOBAL, DICS_PROPCHANGE, DIF_PROPERTYCHANGE, ENUM, ERROR_INVALID_PARAMETER,
    ERROR_INVALID_USER_BUFFER, ERROR_NO_SUCH_DEVINST, PROFILE_ENUM, hook_SetupDiCallClassInstaller, hook_SetupDiSetClassInstallParamsW
)

INSTANCE = 'PCI\\VEN_8086&DEV_3E92&SUBSYS_08941028&REV_00\\4&1a2b3c4d&0&00'


class SetupDiTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"

    DATA = 0x140000800     # inside the shellcode memory

    STACK = DATA + 0x300
    INFO = DATA + 0x40         # the SP_DEVINFO_DATA
    DEVICE = DATA + 0x80       # Wine's record of the device
    NAME = DATA + 0xc0
    PARAMS = DATA + 0x200

    RETURN = 0x140000010

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling(code=b'\x90' * 8, rootfs=cls.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)
        cls.ql.mem.write(cls.DATA, b'\x00' * 0x400)

    def setUp(self) -> None:
        ql = self.ql
        ql.os.setupdi_parameters = {}

        # the device of the machine, in the overlay of the registry
        manager = ql.os.registry_manager
        manager.regconf.write(f'{ENUM}\\{INSTANCE}', 'ConfigFlags', REG_TYPES['REG_DWORD'], 0)
        self.addCleanup(self.forget)

        # SP_DEVINFO_DATA: the size, the class, the instance, and the address of the record of the device, which has the address of the instance id
        ql.mem.write(self.INFO, struct.pack('<I16sIQ', 32, bytes(16), 0, self.DEVICE))
        ql.mem.write(self.DEVICE, struct.pack('<QQI4xQ', 0, 0, 0, self.NAME))
        ql.mem.write(self.NAME, INSTANCE.encode('utf-16le') + b'\x00\x00')

    def forget(self) -> None:
        regconf = self.ql.os.registry_manager.regconf

        for name in [name for name in regconf.conf if name.startswith((f'{ENUM}\\PCI', PROFILE_ENUM))]:
            regconf.remove_key(name)

    def flags(self, name: str = 'ConfigFlags', where: str = ENUM) -> int:
        return next((value for found, _, value in self.ql.os.registry_manager.values(f'{where}\\{INSTANCE}') if found == name), None)

    def set_parameters(self, function: int = DIF_PROPERTYCHANGE, state: int = DICS_DISABLE, scope: int = DICS_FLAG_GLOBAL, size: int = 20) -> int:
        self.ql.mem.write(self.PARAMS, struct.pack('<IIIII', 8, function, state, scope, 0))

        regs = self.ql.arch.regs
        regs.rsp = self.STACK
        self.ql.mem.write_ptr(self.STACK, self.RETURN, 8)

        regs.rcx, regs.rdx, regs.r8, regs.r9 = 0x1000, self.INFO, self.PARAMS, size

        return hook_SetupDiSetClassInstallParamsW(self.ql, 0x140000000, 'SetupDiSetClassInstallParamsW')

    def call(self, function: int = DIF_PROPERTYCHANGE, data: int = None) -> int:
        regs = self.ql.arch.regs
        regs.rsp = self.STACK
        self.ql.mem.write_ptr(self.STACK, self.RETURN, 8)

        regs.rcx, regs.rdx, regs.r8 = function, 0x1000, self.INFO if data is None else data
        regs.arch_pc = 0x140000000

        hook_SetupDiCallClassInstaller(self.ql, 0x140000000, 'SetupDiCallClassInstaller')

        return regs.eax if regs.arch_pc == self.RETURN else None

    def last_error(self) -> int:
        from qiling.os.windows.ntthread import teb_of, TEB_LAST_ERROR

        return self.ql.mem.read_ptr(teb_of(self.ql, self.ql.os.thread_manager.cur_thread) + TEB_LAST_ERROR, 4)

    def test_a_device_is_disabled_and_enabled_again_for_the_whole_machine(self):
        self.set_parameters(state=DICS_DISABLE)
        self.assertEqual(self.call(), 1)
        self.assertEqual(self.flags(), 1)
        self.assertEqual(self.ql.arch.regs.rsp, self.STACK + 8)

        self.set_parameters(state=DICS_ENABLE)
        self.assertEqual(self.call(), 1)
        self.assertEqual(self.flags(), 0)

    def test_a_change_for_the_hardware_profile_goes_to_the_profile(self):
        self.set_parameters(state=DICS_DISABLE, scope=DICS_FLAG_CONFIGSPECIFIC)

        self.assertEqual(self.call(), 1)
        self.assertEqual(self.flags(), 0)
        self.assertEqual(self.flags('CSConfigFlags', PROFILE_ENUM), 1)

    def test_a_restart_leaves_the_configuration_as_it_is(self):
        self.set_parameters(state=DICS_PROPCHANGE)

        self.assertEqual(self.call(), 1)
        self.assertEqual(self.flags(), 0)

    def test_the_other_flags_of_the_configuration_stay(self):
        self.ql.os.registry_manager.regconf.write(f'{ENUM}\\{INSTANCE}', 'ConfigFlags', REG_TYPES['REG_DWORD'], 0x20)

        self.set_parameters(state=DICS_DISABLE)
        self.call()
        self.assertEqual(self.flags(), 0x21)

        self.set_parameters(state=DICS_ENABLE)
        self.call()
        self.assertEqual(self.flags(), 0x20)

    def test_without_the_parameters_that_were_set_the_change_is_refused(self):
        self.assertEqual(self.call(), 0)
        self.assertEqual(self.last_error(), ERROR_INVALID_USER_BUFFER)

        # parameters that are for another function do not count
        self.set_parameters(function=0x13, size=8)
        self.assertEqual(self.call(), 0)
        self.assertEqual(self.last_error(), ERROR_INVALID_USER_BUFFER)

    def test_parameters_are_set_with_the_size_of_their_structure_or_cleared(self):
        self.assertEqual(self.set_parameters(size=12), 0)
        self.assertEqual(self.last_error(), ERROR_INVALID_USER_BUFFER)

        self.assertEqual(self.set_parameters(), 1)

        regs = self.ql.arch.regs
        regs.r8, regs.r9 = 0, 0
        self.assertEqual(hook_SetupDiSetClassInstallParamsW(self.ql, 0x140000000, 'SetupDiSetClassInstallParamsW'), 1)
        self.assertEqual(self.call(), 0)

    def test_a_device_that_is_not_there_or_not_a_device_is_an_error(self):
        self.forget()
        self.set_parameters()

        self.assertEqual(self.call(), 0)
        self.assertEqual(self.last_error(), ERROR_NO_SUCH_DEVINST)

        self.ql.mem.write(self.INFO, struct.pack('<I', 28))
        self.assertEqual(self.call(), 0)
        self.assertEqual(self.last_error(), ERROR_INVALID_PARAMETER)

    def test_every_other_function_is_left_to_wine(self):
        self.set_parameters()

        # the function does not return: the code of Wine goes on
        self.assertIsNone(self.call(function=0x1))
        self.assertEqual(self.ql.arch.regs.arch_pc, 0x140000000)


if __name__ == "__main__":
    unittest.main()
