#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import os
import shutil
import sys
import unittest

sys.path.append("..")

from unicorn.unicorn_const import UC_PROT_READ

from qiling import Qiling
from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
from qiling.os.windows.const import (
    MEM_MAPPED,
    STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_SUCCESS,
    STATUS_UNSUCCESSFUL
)
from qiling.os.windows.ntlocale import (
    NLS_SECTION_CASEMAP,
    NLS_SECTION_CODEPAGE,
    NLS_SECTION_NORMALIZE,
    NLS_SECTION_SORTKEYS,
    STATUS_INVALID_PARAMETER_1,
    register
)
from qiling.os.windows.ntmemory import memory_of
from qiling.os.windows.ntsyscall import NtSyscallDispatcher, NtSyscallTable, PythonBackend

NTINITIALIZENLS = 0x53
NTGETNLSSECTION = 0x2e
NTQUERYLOCALE   = 0x61
NTQUERYUILANG   = 0x62
NTQUERYINSTALL  = 0x63

TABLE = {
    NTINITIALIZENLS : 'NtInitializeNlsFiles',
    NTGETNLSSECTION : 'NtGetNlsSectionPtr',
    NTQUERYLOCALE   : 'NtQueryDefaultLocale',
    NTQUERYUILANG   : 'NtQueryDefaultUILanguage',
    NTQUERYINSTALL  : 'NtQueryInstallUILanguage'
}

NLS_DIR = 'C:\\Windows\\Temp\\qlnlstest'

# what the normalization forms are called in the file names, by their id
NORMALIZATION = {1: 'normnfc', 2: 'normnfd', 5: 'normnfkc', 6: 'normnfkd', 13: 'normidna'}


class NtLocaleTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"

    STACK = 0x140000400
    SCRATCH = 0x140001000

    PTR  = SCRATCH
    LCID = SCRATCH + 0x10
    SIZE = SCRATCH + 0x20

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling(code=b'\x90' * 8, rootfs=cls.ROOTFS, archtype=QL_ARCH.X8664, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.OFF)

    def setUp(self) -> None:
        # the tables are looked up in a directory of the test, with small files in place of the real ones
        self.host_dir = self.ql.os.path.virtual_to_host_path(NLS_DIR)
        os.makedirs(self.host_dir, exist_ok=True)
        self.addCleanup(shutil.rmtree, self.host_dir, True)

        self.ql.os.profile.set('WINE', 'nlsdir', NLS_DIR)
        self.addCleanup(self.ql.os.profile.remove_option, 'WINE', 'nlsdir')

        self.ql.os.nls_views = {}
        self.addCleanup(memory_of(self.ql).release_all)

        backend = PythonBackend()
        register(backend)
        self.dispatcher = NtSyscallDispatcher(NtSyscallTable(TABLE), backend)

        self.ql.mem.write(self.SCRATCH, b'\xcc' * 0x40)

    def syscall(self, number: int, *args: int, stack: tuple[int, ...] = ()) -> int:
        regs = self.ql.arch.regs
        regs.eax = number

        for name, value in zip(('r10', 'rdx', 'r8', 'r9'), args):
            regs.write(name, value)

        regs.rsp = self.STACK

        for i, value in enumerate(stack):
            self.ql.mem.write_ptr(self.STACK + 0x28 + i * 8, value)

        self.dispatcher(self.ql)

        return regs.eax

    def table(self, name: str, content: bytes = b'') -> bytes:
        content = content or f'content of {name}'.encode()

        with open(os.path.join(self.host_dir, name), 'wb') as f:
            f.write(content)

        return content

    def mapped(self) -> tuple[int, int]:
        return self.ql.mem.read_ptr(self.PTR, 8), self.ql.mem.read_ptr(self.SIZE, 8)

    def perms(self, address: int) -> int:
        return next(perms for start, end, perms, *_ in self.ql.mem.map_info if start <= address < end)

    # NtInitializeNlsFiles

    def initialize(self) -> int:
        return self.syscall(NTINITIALIZENLS, self.PTR, self.LCID, self.SIZE)

    def test_the_locale_table_is_mapped_for_reading(self):
        content = self.table('locale.nls')

        self.assertEqual(self.initialize(), STATUS_SUCCESS)

        base, size = self.mapped()

        self.assertEqual(size, len(content))
        self.assertEqual(bytes(self.ql.mem.read(base, len(content))), content)
        self.assertEqual(self.perms(base), UC_PROT_READ)

        self.assertEqual(memory_of(self.ql).query(base)['type'], MEM_MAPPED)

    def test_the_system_locale_is_reported(self):
        self.table('locale.nls')
        self.initialize()

        self.assertEqual(self.ql.mem.read_ptr(self.LCID, 4), self.ql.os.profile.getint('SYSTEM', 'language'))

    def test_a_missing_locale_table(self):
        self.assertEqual(self.initialize(), STATUS_OBJECT_NAME_NOT_FOUND)

        # the locale is known whatever happens to the file
        self.assertEqual(self.ql.mem.read_ptr(self.LCID, 4), self.ql.os.profile.getint('SYSTEM', 'language'))

    # NtGetNlsSectionPtr

    def section(self, kind: int, ident: int = 0) -> int:
        return self.syscall(NTGETNLSSECTION, kind, ident, 0, self.PTR, stack=(self.SIZE,))

    def test_tables_are_found_by_their_type_and_id(self):
        wanted = {
            (NLS_SECTION_SORTKEYS, 0): 'sortdefault.nls',
            (NLS_SECTION_CASEMAP, 0): 'l_intl.nls',
            (NLS_SECTION_CODEPAGE, 1252): 'c_1252.nls',
            (NLS_SECTION_CODEPAGE, 437): 'c_437.nls',
            (NLS_SECTION_CODEPAGE, 10000): 'c_10000.nls',
            **{(NLS_SECTION_NORMALIZE, ident): f'{name}.nls' for ident, name in NORMALIZATION.items()}
        }

        for (kind, ident), name in wanted.items():
            with self.subTest(kind=kind, ident=ident):
                content = self.table(name)

                self.assertEqual(self.section(kind, ident), STATUS_SUCCESS)

                base, size = self.mapped()

                self.assertEqual(size, len(content))
                self.assertEqual(bytes(self.ql.mem.read(base, size)), content)

    def test_a_table_is_mapped_once(self):
        self.table('l_intl.nls')

        self.section(NLS_SECTION_CASEMAP)
        first = self.mapped()

        self.section(NLS_SECTION_CASEMAP)

        self.assertEqual(self.mapped(), first)

    def test_requests_that_do_not_make_sense(self):
        self.assertEqual(self.section(0x7f), STATUS_INVALID_PARAMETER_1)
        self.assertEqual(self.section(NLS_SECTION_SORTKEYS, 1), STATUS_INVALID_PARAMETER_1)
        self.assertEqual(self.section(NLS_SECTION_CASEMAP, 1), STATUS_UNSUCCESSFUL)
        self.assertEqual(self.section(NLS_SECTION_NORMALIZE, 99), STATUS_OBJECT_NAME_NOT_FOUND)

    def test_a_table_that_is_not_there(self):
        self.assertEqual(self.section(NLS_SECTION_CODEPAGE, 1252), STATUS_OBJECT_NAME_NOT_FOUND)

    # languages

    def distinct_languages(self) -> None:
        # the user and the system have different ones, so that mixing them up shows
        profile = self.ql.os.profile

        for section, language in (('USER', 0x409), ('SYSTEM', 0x407)):
            self.addCleanup(profile.set, section, 'language', profile.get(section, 'language'))
            profile.set(section, 'language', str(language))

    def test_the_default_locales_come_from_the_profile(self):
        self.distinct_languages()

        self.assertEqual(self.syscall(NTQUERYLOCALE, 1, self.LCID), STATUS_SUCCESS)
        self.assertEqual(self.ql.mem.read_ptr(self.LCID, 4), 0x409)

        self.assertEqual(self.syscall(NTQUERYLOCALE, 0, self.LCID), STATUS_SUCCESS)
        self.assertEqual(self.ql.mem.read_ptr(self.LCID, 4), 0x407)

    def test_the_user_interface_languages_come_from_the_profile(self):
        self.distinct_languages()

        self.assertEqual(self.syscall(NTQUERYUILANG, self.LCID), STATUS_SUCCESS)
        self.assertEqual(self.ql.mem.read_ptr(self.LCID, 2), 0x409)

        self.assertEqual(self.syscall(NTQUERYINSTALL, self.LCID), STATUS_SUCCESS)
        self.assertEqual(self.ql.mem.read_ptr(self.LCID, 2), 0x407)

    def test_the_system_locale_of_the_tables_is_the_system_one(self):
        self.distinct_languages()
        self.table('locale.nls')

        self.initialize()

        self.assertEqual(self.ql.mem.read_ptr(self.LCID, 4), 0x407)

if __name__ == "__main__":
    unittest.main()
