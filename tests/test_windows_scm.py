#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import os
import struct
import sys
import unittest

sys.path.append("..")

from qiling import Qiling
from qiling.const import QL_VERBOSE
from qiling.os.windows import scm
from qiling.os.windows.ntthread import TEB_LAST_ERROR


class ScmTest(unittest.TestCase):
    """The functions of the service control manager, called with their parameters as the hooks of the emulator are"""

    ROOTFS = "../examples/rootfs/x8664_windows"
    IMAGE = os.path.join(ROOTFS, 'bin', 'x8664_hello.exe')

    SCRATCH = 0x7ffffffdf000

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling([cls.IMAGE], cls.ROOTFS, verbose=QL_VERBOSE.OFF)

    def setUp(self) -> None:
        self.ql.os.nt_running_services = set()
        self.ql.mem.write(self.SCRATCH, b'\xcc' * 0x100)
        self.set_error(0)

        self.addCleanup(self.remove_services)

    def remove_services(self) -> None:
        regconf = self.ql.os.registry_manager.regconf

        for name in ('QlTestService', 'QlOther'):
            regconf.remove_key(regconf.canonical_key(scm._key(name)) or scm._key(name))

    def set_error(self, value: int) -> None:
        self.ql.mem.write_ptr(self.ql.loader.TEB.TebAddress + TEB_LAST_ERROR, value, 4)

    def error(self) -> int:
        return self.ql.mem.read_ptr(self.ql.loader.TEB.TebAddress + TEB_LAST_ERROR, 4)

    def call(self, name: str, **params) -> int:
        # the function that the decorator wraps takes the parameters already decoded
        return scm.EMULATIONS[name].__wrapped__(self.ql, 0, params)

    def manager(self, database=None) -> int:
        return self.call('OpenSCManagerW', lpMachineName=None, lpDatabaseName=database, dwDesiredAccess=0xf003f)

    def create(self, manager: int, name: str = 'QlTestService', kind: int = scm.SERVICE_KERNEL_DRIVER, start: int = 3, binary='C:\\Windows\\x.sys', **extra) -> int:
        params = dict(hSCManager=manager, lpServiceName=name, lpDisplayName=None, dwDesiredAccess=0xf01ff, dwServiceType=kind, dwStartType=start, dwErrorControl=1,
                      lpBinaryPathName=binary, lpLoadOrderGroup=None, lpdwTagId=0, lpDependencies=0, lpServiceStartName=None, lpPassword=None)
        params.update(extra)

        return self.call('CreateServiceW', **params)

    def open(self, manager: int, name: str = 'QlTestService') -> int:
        return self.call('OpenServiceW', hSCManager=manager, lpServiceName=name, dwDesiredAccess=0x20)

    def status(self, service: int) -> tuple:
        self.assertEqual(self.call('QueryServiceStatus', hService=service, lpServiceStatus=self.SCRATCH), 1)

        return struct.unpack('<7I', bytes(self.ql.mem.read(self.SCRATCH, 28)))

    def test_the_manager_opens_for_the_services_that_are_active_and_not_for_other_databases(self):
        self.assertNotEqual(self.manager(), 0)
        self.assertNotEqual(self.manager('ServicesActive'), 0)

        self.assertEqual(self.manager('ServicesFailed'), 0)
        self.assertEqual(self.error(), scm.ERROR_DATABASE_DOES_NOT_EXIST)

    def test_a_created_service_is_in_the_registry_with_what_it_was_given(self):
        manager = self.manager()
        self.assertNotEqual(self.create(manager, lpDisplayName='A test', lpServiceStartName='LocalSystem'), 0)

        values = {name.casefold(): (data) for name, _, data in self.ql.os.registry_manager.values(scm._key('QlTestService'))}

        self.assertEqual((values['type'], values['start'], values['errorcontrol']), (1, 3, 1))
        self.assertEqual((values['imagepath'], values['displayname'], values['objectname']), ('C:\\Windows\\x.sys', 'A test', 'LocalSystem'))

    def test_creating_a_service_that_exists_fails_and_opening_it_finds_it(self):
        manager = self.manager()
        self.assertNotEqual(self.create(manager), 0)

        self.assertEqual(self.create(manager), 0)
        self.assertEqual(self.error(), scm.ERROR_SERVICE_EXISTS)

        # whatever the case of the name
        self.assertNotEqual(self.open(manager, 'qltestSERVICE'), 0)

        self.assertEqual(self.open(manager, 'QlOther'), 0)
        self.assertEqual(self.error(), scm.ERROR_SERVICE_DOES_NOT_EXIST)

    def test_services_with_names_or_parameters_that_are_not_valid_are_refused(self):
        manager = self.manager()

        for kwargs in (dict(name='a\\b'), dict(name=''), dict(kind=0x4), dict(start=5), dict(binary=None)):
            self.set_error(0)

            self.assertEqual(self.create(manager, **kwargs), 0, kwargs)
            self.assertIn(self.error(), (scm.ERROR_INVALID_NAME, scm.ERROR_INVALID_PARAMETER), kwargs)

        self.assertEqual(self.create(0x1234), 0)
        self.assertEqual(self.error(), scm.ERROR_INVALID_HANDLE)

    def test_a_service_is_stopped_started_stopped_and_cannot_be_started_or_stopped_twice(self):
        service = self.create(self.manager())

        self.assertEqual(self.status(service)[:3], (scm.SERVICE_KERNEL_DRIVER, scm.SERVICE_STOPPED, 0))

        self.assertEqual(self.call('StartServiceW', hService=service, dwNumServiceArgs=0, lpServiceArgVectors=0), 1)
        self.assertEqual(self.status(service)[:3], (scm.SERVICE_KERNEL_DRIVER, scm.SERVICE_RUNNING, scm.SERVICE_ACCEPT_STOP))

        self.assertEqual(self.call('StartServiceW', hService=service, dwNumServiceArgs=0, lpServiceArgVectors=0), 0)
        self.assertEqual(self.error(), scm.ERROR_SERVICE_ALREADY_RUNNING)

        self.assertEqual(self.call('ControlService', hService=service, dwControl=scm.SERVICE_CONTROL_STOP, lpServiceStatus=self.SCRATCH), 1)
        self.assertEqual(struct.unpack('<2I', bytes(self.ql.mem.read(self.SCRATCH, 8))), (scm.SERVICE_KERNEL_DRIVER, scm.SERVICE_STOPPED))

        self.assertEqual(self.call('ControlService', hService=service, dwControl=scm.SERVICE_CONTROL_STOP, lpServiceStatus=self.SCRATCH), 0)
        self.assertEqual(self.error(), scm.ERROR_SERVICE_NOT_ACTIVE)

        self.assertEqual(self.call('ControlService', hService=service, dwControl=0x99, lpServiceStatus=self.SCRATCH), 0)
        self.assertEqual(self.error(), scm.ERROR_INVALID_SERVICE_CONTROL)

    def test_a_disabled_service_does_not_start(self):
        service = self.create(self.manager(), start=scm.SERVICE_DISABLED)

        self.assertEqual(self.call('StartServiceW', hService=service, dwNumServiceArgs=0, lpServiceArgVectors=0), 0)
        self.assertEqual(self.error(), scm.ERROR_SERVICE_DISABLED)

    def test_the_extended_status_has_the_room_it_needs(self):
        service = self.create(self.manager())

        self.assertEqual(self.call('QueryServiceStatusEx', hService=service, InfoLevel=0, lpBuffer=self.SCRATCH, cbBufSize=8, pcbBytesNeeded=self.SCRATCH + 0x80), 0)
        self.assertEqual((self.error(), self.ql.mem.read_ptr(self.SCRATCH + 0x80, 4)), (scm.ERROR_INSUFFICIENT_BUFFER, 36))

        self.assertEqual(self.call('QueryServiceStatusEx', hService=service, InfoLevel=0, lpBuffer=self.SCRATCH, cbBufSize=36, pcbBytesNeeded=self.SCRATCH + 0x80), 1)
        self.assertEqual(self.ql.mem.read_ptr(self.SCRATCH + 4, 4), scm.SERVICE_STOPPED)

        self.assertEqual(self.call('QueryServiceStatusEx', hService=service, InfoLevel=7, lpBuffer=self.SCRATCH, cbBufSize=36, pcbBytesNeeded=self.SCRATCH + 0x80), 0)
        self.assertEqual(self.error(), scm.ERROR_INVALID_LEVEL)

    def test_a_deleted_service_is_gone_and_the_handles_are_closed_once(self):
        manager = self.manager()
        service = self.create(manager)

        self.assertEqual(self.call('DeleteService', hService=service), 1)

        # the handle that was left does not lead to anything, and the name is free again
        self.assertEqual(self.call('QueryServiceStatus', hService=service, lpServiceStatus=self.SCRATCH), 0)
        self.assertEqual(self.open(manager), 0)
        self.assertNotEqual(self.create(manager), 0)

        self.assertEqual(self.call('CloseServiceHandle', hSCObject=service), 1)
        self.assertEqual(self.call('CloseServiceHandle', hSCObject=service), 0)
        self.assertEqual(self.error(), scm.ERROR_INVALID_HANDLE)


if __name__ == "__main__":
    unittest.main()
