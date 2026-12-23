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
from qiling.os.windows.machine import DEFAULT_SERVICES, Service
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

        for name in ('QlTestService', 'QlOther', 'QlEnumA', 'QlEnumB', 'QlEnumC'):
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

    def text(self, pointer: int) -> str:
        return self.ql.os.utils.read_wstring(pointer)

    def query_config(self, service: int, room: int = 0x400) -> int:
        return self.call('QueryServiceConfigW', hService=service, lpServiceConfig=self.SCRATCH + 0x200, cbBufSize=room, pcbBytesNeeded=self.SCRATCH + 0xf0)

    def config(self) -> dict:
        kind, start, control, binary, group, tag, dependencies, start_name, display = struct.unpack('<III4xQQI4xQQQ', bytes(self.ql.mem.read(self.SCRATCH + 0x200, 64)))

        return dict(type=kind, start=start, control=control, binary=self.text(binary), group=self.text(group), tag=tag, dependencies=self.text(dependencies), start_name=self.text(start_name),
                    display=self.text(display))

    def test_the_configuration_is_what_the_service_was_made_with_and_defaults_for_what_it_was_not(self):
        manager = self.manager()

        self.create(manager, kind=scm.SERVICE_WIN32_OWN_PROCESS, start=2, binary='C:\\Windows\\a.exe', lpDisplayName='Alpha', lpLoadOrderGroup='Base')
        self.assertEqual(self.query_config(self.open(manager)), 1)

        self.assertEqual(self.config(), dict(type=0x10, start=2, control=1, binary='C:\\Windows\\a.exe', group='Base', tag=0, dependencies='', start_name='LocalSystem', display='Alpha'))

        # a driver has no account, and its display name is its name
        self.call('DeleteService', hService=self.open(manager))
        self.create(manager)
        self.assertEqual(self.query_config(self.open(manager)), 1)

        self.assertEqual((self.config()['start_name'], self.config()['display'], self.config()['type']), ('', 'QlTestService', 1))

    def test_a_buffer_that_is_too_small_for_the_configuration_is_told_how_big_it_has_to_be(self):
        manager = self.manager()
        self.create(manager)

        service = self.open(manager)

        self.assertEqual(self.query_config(service, room=64), 0)
        self.assertEqual(self.error(), scm.ERROR_INSUFFICIENT_BUFFER)

        needed = self.ql.mem.read_ptr(self.SCRATCH + 0xf0, 4)
        self.assertGreater(needed, 64)

        self.assertEqual(self.query_config(service, room=needed), 1)

    def change(self, service: int, **params) -> int:
        values = dict(hService=service, dwServiceType=scm.SERVICE_NO_CHANGE, dwStartType=scm.SERVICE_NO_CHANGE, dwErrorControl=scm.SERVICE_NO_CHANGE, lpBinaryPathName=None,
                      lpLoadOrderGroup=None, lpdwTagId=0, lpDependencies=0, lpServiceStartName=None, lpPassword=None, lpDisplayName=None)
        values.update(params)

        return self.call('ChangeServiceConfigW', **values)

    def test_changing_the_configuration_changes_what_is_given_and_leaves_the_rest(self):
        manager = self.manager()
        self.create(manager, lpDisplayName='Before')
        service = self.open(manager)

        self.assertEqual(self.change(service, dwStartType=scm.SERVICE_DISABLED, lpBinaryPathName='C:\\Windows\\new.sys'), 1)
        self.query_config(service)

        self.assertEqual({key: value for key, value in self.config().items() if key in ('type', 'start', 'binary', 'display')},
                         dict(type=1, start=scm.SERVICE_DISABLED, binary='C:\\Windows\\new.sys', display='Before'))

        self.assertEqual(self.change(service, lpDisplayName='After', dwErrorControl=3), 1)
        self.query_config(service)
        self.assertEqual((self.config()['display'], self.config()['control']), ('After', 3))

        # a disabled service does not start
        self.assertEqual(self.call('StartServiceW', hService=service, dwNumServiceArgs=0, lpServiceArgVectors=0), 0)

    def test_a_configuration_that_is_not_valid_is_not_changed(self):
        manager = self.manager()
        self.create(manager)
        service = self.open(manager)

        for params in (dict(dwServiceType=0x4), dict(dwStartType=9), dict(lpBinaryPathName='')):
            self.set_error(0)

            self.assertEqual(self.change(service, **params), 0, params)
            self.assertEqual(self.error(), scm.ERROR_INVALID_PARAMETER)

        self.assertEqual(self.change(0x1234), 0)
        self.assertEqual(self.error(), scm.ERROR_INVALID_HANDLE)

    def enumerate(self, manager: int, room: int = 0x1000, kind: int = 0x3b, state: int = 3, resume: int = 0, extended: bool = False) -> tuple:
        """(result, [(name, display, type, state)] and what the call said about the rest) of one call; the services that are not the ones of these tests are left out"""

        self.ql.mem.write_ptr(self.SCRATCH + 0xe0, resume, 4)
        common = dict(hSCManager=manager, dwServiceType=kind, dwServiceState=state, lpServices=self.SCRATCH + 0x200, cbBufSize=room, pcbBytesNeeded=self.SCRATCH + 0xf0,
                      lpServicesReturned=self.SCRATCH + 0xf8, lpResumeHandle=self.SCRATCH + 0xe0)

        if extended:
            result = self.call('EnumServicesStatusExW', InfoLevel=0, pszGroupName=None, **common)
            size = 56
        else:
            result = self.call('EnumServicesStatusW', **common)
            size = 48

        count = self.ql.mem.read_ptr(self.SCRATCH + 0xf8, 4)
        entries = []

        for i in range(count):
            name_ptr, display_ptr = struct.unpack('<QQ', bytes(self.ql.mem.read(self.SCRATCH + 0x200 + size * i, 16)))
            kind_value, state_value = struct.unpack('<II', bytes(self.ql.mem.read(self.SCRATCH + 0x200 + size * i + 16, 8)))

            entries.append((self.text(name_ptr), self.text(display_ptr), kind_value, state_value))

        ours = [entry for entry in entries if entry[0].startswith('QlEnum')]

        return result, ours, (self.ql.mem.read_ptr(self.SCRATCH + 0xf0, 4), self.ql.mem.read_ptr(self.SCRATCH + 0xe0, 4))

    def make_three(self, manager: int) -> None:
        self.create(manager, name='QlEnumA', kind=scm.SERVICE_KERNEL_DRIVER)
        self.create(manager, name='QlEnumB', kind=scm.SERVICE_WIN32_OWN_PROCESS, lpDisplayName='Bee')
        self.create(manager, name='QlEnumC', kind=scm.SERVICE_FILE_SYSTEM_DRIVER)

        self.call('StartServiceW', hService=self.open(manager, 'QlEnumC'), dwNumServiceArgs=0, lpServiceArgVectors=0)

    def test_the_services_are_listed_with_their_display_names_types_and_states(self):
        manager = self.manager()
        self.make_three(manager)

        result, entries, _ = self.enumerate(manager)

        self.assertEqual(result, 1)
        self.assertEqual(entries, [('QlEnumA', 'QlEnumA', 1, scm.SERVICE_STOPPED), ('QlEnumB', 'Bee', 0x10, scm.SERVICE_STOPPED), ('QlEnumC', 'QlEnumC', 2, scm.SERVICE_RUNNING)])

        # the extended records have the same names, in records that are a little bigger
        self.assertEqual(self.enumerate(manager, extended=True)[1], entries)

    def test_the_types_and_the_states_select_what_is_listed(self):
        manager = self.manager()
        self.make_three(manager)

        self.assertEqual([entry[0] for entry in self.enumerate(manager, kind=0x0b)[1]], ['QlEnumA', 'QlEnumC'])         # drivers
        self.assertEqual([entry[0] for entry in self.enumerate(manager, kind=0x30)[1]], ['QlEnumB'])                     # programs
        self.assertEqual([entry[0] for entry in self.enumerate(manager, state=scm.SERVICE_ACTIVE)[1]], ['QlEnumC'])
        self.assertEqual([entry[0] for entry in self.enumerate(manager, state=scm.SERVICE_INACTIVE)[1]], ['QlEnumA', 'QlEnumB'])

    def test_a_buffer_that_is_too_small_gets_what_fits_and_the_rest_can_be_asked_for(self):
        manager = self.manager()
        self.make_three(manager)

        everything = self.enumerate(manager)[1]
        total = len(self.listed_names(manager))

        # room for two records and their strings, and for no more
        result, entries, (needed, resume) = self.enumerate(manager, room=2 * (48 + 2 * 2 * 8 + 4))

        self.assertEqual(result, 0)
        self.assertEqual(self.error(), scm.ERROR_MORE_DATA)
        self.assertGreater(needed, 0)
        self.assertLess(resume, total)

        # the first call, then what comes after: nothing is listed twice or missed
        seen = [entry[0] for entry in entries]

        while resume:
            result, entries, (_, resume) = self.enumerate(manager, room=0x1000, resume=resume)
            seen += [entry[0] for entry in entries]

        self.assertEqual(seen, [entry[0] for entry in everything])
        self.assertEqual(result, 1)

    def listed_names(self, manager: int) -> list:
        return scm._listed(self.ql, 0x3b, 3)

    def test_a_key_without_a_type_is_not_a_service_and_a_bad_handle_or_level_is_refused(self):
        regconf = self.ql.os.registry_manager.regconf
        regconf.write(regconf.canonical_key(scm._key('QlEnumA')) or scm._key('QlEnumA'), 'Start', 4, 3)

        manager = self.manager()
        self.assertEqual(self.enumerate(manager)[1], [])

        self.assertEqual(self.enumerate(0x1234)[0], 0)
        self.assertEqual(self.error(), scm.ERROR_INVALID_HANDLE)

        common = dict(hSCManager=manager, InfoLevel=3, dwServiceType=0x3b, dwServiceState=3, lpServices=self.SCRATCH + 0x200, cbBufSize=0x100, pcbBytesNeeded=self.SCRATCH + 0xf0,
                      lpServicesReturned=self.SCRATCH + 0xf8, lpResumeHandle=0, pszGroupName=None)

        self.assertEqual(self.call('EnumServicesStatusExW', **common), 0)
        self.assertEqual(self.error(), scm.ERROR_INVALID_LEVEL)

    def test_the_description_is_set_and_read_back_and_the_failure_actions_are_accepted(self):
        manager = self.manager()
        self.create(manager)
        service = self.open(manager)

        def query(level: int, room: int = 0x200) -> int:
            return self.call('QueryServiceConfig2W', hService=service, dwInfoLevel=level, lpBuffer=self.SCRATCH + 0x200, cbBufSize=room, pcbBytesNeeded=self.SCRATCH + 0xf0)

        # no description is a null pointer
        self.assertEqual(query(1), 1)
        self.assertEqual(self.ql.mem.read_ptr(self.SCRATCH + 0x200, 8), 0)

        text = 'A service for the tests'
        self.ql.mem.write(self.SCRATCH + 0x100, text.encode('utf-16le') + b'\x00\x00')
        self.ql.mem.write_ptr(self.SCRATCH + 0x60, self.SCRATCH + 0x100, 8)

        self.assertEqual(self.call('ChangeServiceConfig2W', hService=service, dwInfoLevel=1, lpInfo=self.SCRATCH + 0x60), 1)

        self.assertEqual(query(1), 1)
        self.assertEqual(self.text(self.ql.mem.read_ptr(self.SCRATCH + 0x200, 8)), text)

        self.assertEqual(query(1, room=8), 0)
        self.assertEqual(self.error(), scm.ERROR_INSUFFICIENT_BUFFER)
        self.assertEqual(self.ql.mem.read_ptr(self.SCRATCH + 0xf0, 4), 8 + len(text) * 2 + 2)

        # failure actions: accepted, and none are reported back
        self.assertEqual(self.call('ChangeServiceConfig2W', hService=service, dwInfoLevel=2, lpInfo=self.SCRATCH + 0x60), 1)
        self.assertEqual(query(2), 1)

        self.assertEqual(query(9), 0)
        self.assertEqual(self.error(), scm.ERROR_INVALID_LEVEL)

    def test_the_default_services_are_made_once_and_run(self):
        # they belong to the machine, not to a test: they are there, and are put back as they were
        self.addCleanup(lambda: self.ql.os.__dict__.pop('nt_running_services', None))

        scm.seed_services(self.ql, DEFAULT_SERVICES)
        scm.seed_services(self.ql, DEFAULT_SERVICES)

        names = {service.name for service in DEFAULT_SERVICES}
        listed = scm._listed(self.ql, 0x3b, scm.SERVICE_ACTIVE)

        self.assertTrue(names <= set(listed))
        self.assertEqual(len([name for name in listed if name in names]), len(names))

        values = scm._values(self.ql, 'EventLog')
        self.assertEqual((values['type'], values['start'], values['displayname']), (0x20, 2, 'Windows Event Log'))

        # a service of the machine is a service like the others
        manager = self.manager()
        service = self.open(manager, 'EventLog')

        self.assertEqual(self.status(service)[1], scm.SERVICE_RUNNING)

        # the registry of the test is the one of the emulator: the keys that were made are taken away
        regconf = self.ql.os.registry_manager.regconf

        for name in names:
            regconf.remove_key(regconf.canonical_key(scm._key(name)) or scm._key(name))

    def test_a_service_that_is_not_running_is_made_and_stays_stopped(self):
        self.addCleanup(lambda: self.ql.os.__dict__.pop('nt_running_services', None))

        scm.seed_services(self.ql, [Service('QlEnumA', 'Idle', type=0x10, start=3, running=False, image='C:\\idle.exe')])

        self.assertEqual(scm._listed(self.ql, 0x3b, scm.SERVICE_ACTIVE), [])
        self.assertEqual(scm._listed(self.ql, 0x3b, scm.SERVICE_INACTIVE)[-1:], ['QlEnumA'])

        values = scm._values(self.ql, 'QlEnumA')
        self.assertEqual((values['type'], values['start'], values['imagepath'], values['displayname']), (0x10, 3, 'C:\\idle.exe', 'Idle'))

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
