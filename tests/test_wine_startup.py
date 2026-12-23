#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import json
import os
import socket
import threading
import struct
import sys
import tempfile
import time
import unittest

sys.path.append("..")

from qiling import Qiling
from qiling.const import QL_INTERCEPT, QL_VERBOSE
from qiling.extensions.pipe import SimpleInStream, SimpleOutStream
from qiling.os.windows.api import HANDLE, LPCSTR
from qiling.os.windows.const import FILETIME_UNIX_EPOCH
from qiling.os.windows.ntafd import network_of
from qiling.os.windows.vnet import Server
from qiling.os.windows.fncc import MS64, winsdkapi
from qiling.os.windows.wine_startup import TEB_SIZE, WineStartup

# a copy of the x8664_windows rootfs with Wine's DLLs and nls files overlaid, see examples/scripts/winecollector.py (--nls-dir)
WINE_ROOTFS = os.environ.get('QL_WINE_ROOTFS')

WINE_PROFILE = {'WINE': {'enabled': 'true'}}


class WineTebTest(unittest.TestCase):
    """What Wine's unix side puts in the TEB: this needs no Wine dlls"""

    ROOTFS = '../examples/rootfs/x8664_windows'

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling([os.path.join(cls.ROOTFS, 'bin', 'x8664_hello.exe')], cls.ROOTFS, verbose=QL_VERBOSE.OFF)

        WineStartup(cls.ql, cls.ql.loader).init_teb()

        cls.teb = cls.ql.loader.TEB.TebAddress

    def read(self, offset: int, size: int = 8) -> int:
        return self.ql.mem.read_ptr(self.teb + offset, size)

    def test_the_activation_context_stack_is_set_up(self):
        # ActivationContextStackPointer points at the stack that is part of the TEB, and its frame cache is an empty list
        self.assertEqual(self.read(0x2c8), self.teb + 0x290)

        frame_cache = self.teb + 0x290 + 8

        self.assertEqual((self.read(0x290), self.read(0x298), self.read(0x2a0)), (0, frame_cache, frame_cache))

    def test_the_static_unicode_string_uses_the_static_buffer(self):
        length, maximum, _, buffer = struct.unpack('<HHIQ', bytes(self.ql.mem.read(self.teb + 0x1258, 16)))

        self.assertEqual((length, maximum, buffer), (0, 261 * 2, self.teb + 0x1268))

    def test_the_client_id_names_the_process_and_thread(self):
        self.assertEqual(self.read(0x40), self.ql.os.profile.getint('KERNEL', 'pid'))
        self.assertEqual(self.read(0x48), self.ql.os.thread_manager.cur_thread.id)
        self.assertEqual((self.read(0x7d8), self.read(0x7e0)), (self.read(0x40), self.read(0x48)))


def wine_skip_reason() -> str:
    """Why the tests that need the Wine DLLs cannot run, or an empty string"""

    if not WINE_ROOTFS:
        return 'QL_WINE_ROOTFS is not set: point it to a copy of the x8664_windows rootfs with the Wine overlay (see tests/test_wine.sh)'

    if not os.path.isdir(WINE_ROOTFS):
        return f'QL_WINE_ROOTFS is not a directory: {WINE_ROOTFS}'

    if not os.path.isfile(os.path.join(WINE_ROOTFS, 'Windows', 'wine-overlay.json')):
        return f'no Wine overlay in {WINE_ROOTFS} (Windows/wine-overlay.json): run examples/scripts/winecollector.py on it'

    return ''


@unittest.skipIf(wine_skip_reason(), wine_skip_reason())
class WineStartupTest(unittest.TestCase):
    def make_ql(self, **kwargs) -> Qiling:
        # a run that ends normally keeps the registry keys it made, which would change what the next one asks for
        diff = os.path.join(WINE_ROOTFS, 'registry', 'x8664_hello.exe_diff.json')

        if os.path.exists(diff):
            os.remove(diff)

        return Qiling([os.path.join(WINE_ROOTFS, 'bin', 'x8664_hello.exe')], WINE_ROOTFS, verbose=QL_VERBOSE.OFF, **kwargs)

    def test_only_ntdll_is_mapped_and_it_is_not_intercepted(self):
        ql = self.make_ql(profile=WINE_PROFILE)

        names = [os.path.basename(image.path).casefold() for image in ql.loader.images]
        self.assertEqual(names, ['x8664_hello.exe', 'ntdll.dll'])

        ntdll = ql.loader.images[1]
        self.assertFalse(any(ntdll.base <= ea < ntdll.end for ea in ql.loader.import_symbols))

    def test_ntdll_slots_published_by_the_unix_side_are_set(self):
        ql = self.make_ql(profile=WINE_PROFILE)
        ntdll = ql.loader.import_address_table['ntdll.dll']

        for name in (b'__wine_syscall_dispatcher', b'__wine_unix_call_dispatcher', b'__wine_unixlib_handle'):
            self.assertNotEqual(ql.mem.read_ptr(ntdll[name], 8), 0, name)

    def test_ntdll_maps_kernel32_and_its_imports_sets_up_the_locale_and_walks_the_threads(self):
        ql = self.make_ql(profile=WINE_PROFILE)
        startup = ql.loader.wine_startup
        original_params = ql.loader.PEB.ProcessParameters

        ql.run(timeout=90_000_000)

        names = [name for _, name in startup.trace]

        # the process heap, the parameters (ntdll copies the ones we built and frees ours), the working directory and
        # its volume, the user and the registry settings of ntdll, the image information of the process
        prefix = [
            'NtAllocateVirtualMemory', 'NtAllocateVirtualMemory', 'NtAllocateVirtualMemory', 'NtFreeVirtualMemory',
            'NtOpenFile', 'NtQueryVolumeInformationFile',
            'NtOpenKey', 'NtQuerySystemInformation', 'NtQueryInformationToken', 'NtCreateKey', 'NtOpenKey', 'NtClose',
            'NtOpenKey', 'NtQueryValueKey', 'NtQueryValueKey', 'NtQueryValueKey', 'NtQueryValueKey', 'NtOpenKey', 'NtOpenKey',
            'NtClose', 'NtQueryInformationProcess', 'NtSetInformationProcess', 'NtQueryVirtualMemory'
        ]
        self.assertEqual(names[:len(prefix)], prefix)
        self.assertNotEqual(ql.loader.PEB.ProcessParameters, original_params)

        # then it loads kernel32 and, as that imports it, kernelbase: it finds the file, identifies it, makes a section
        # of it, checks what it is, and maps it
        load = ['NtOpenFile', 'NtOpenFile', 'NtFsControlFile', 'NtCreateSection', 'NtQuerySection', 'NtClose', 'NtMapViewOfSection']
        self.assertEqual(names[len(prefix):len(prefix) + 7], load)
        self.assertEqual(names[len(prefix) + 7:len(prefix) + 14], load)

        loaded = {os.path.basename(image.path).casefold() for image in ql.loader.images}
        self.assertTrue({'kernel32.dll', 'kernelbase.dll'} <= loaded, loaded)

        # it looks for the manifest of the executable, sets up the locale from the nls tables of the overlay, and then, to
        # prepare the thread local storage of the dll it has mapped, walks the threads of the process: the one it is running
        locale = names.index('NtInitializeNlsFiles')
        self.assertEqual(names[locale - 1:locale + 2], ['NtOpenFile', 'NtInitializeNlsFiles', 'NtQueryDefaultLocale'])

        # the tables it maps (the case map, and the code pages of the locale) come first
        walk = locale + 2
        while names[walk] == 'NtGetNlsSectionPtr':
            walk += 1

        self.assertGreater(walk, locale + 2)
        self.assertEqual(names[walk:walk + 3], ['NtGetNextThread', 'NtQueryInformationThread', 'NtGetNextThread'])

        # it goes on to the dlls the program imports, msvcrt among them, and runs the program, which writes to the console and exits
        self.assertIn('msvcrt.dll', loaded)
        self.assertIn('NtContinue', names)
        self.assertEqual(names[-3:], ['NtTerminateProcess', 'NtWriteFile', 'NtTerminateProcess'])
        self.assertIsNone(startup.blocker)
        self.assertEqual(ql.os.exit_code, 0)

    def test_hello_prints_through_wines_own_msvcrt(self):
        ql = self.make_ql(profile=WINE_PROFILE)
        ql.os.stdout = SimpleOutStream(1)

        ql.run(timeout=90_000_000)

        self.assertEqual(ql.os.stdout.read(), b'Hello world!\r\n')

        # the images that ntdll mapped are the ones the loader lists, with the ranges they are mapped at
        images = {os.path.basename(image.path).casefold(): image for image in ql.loader.images}

        for name in ('ntdll.dll', 'kernel32.dll', 'kernelbase.dll', 'msvcrt.dll'):
            self.assertIn(name, images)
            self.assertTrue(all(ql.mem.is_mapped(address, 1) for address in (images[name].base, images[name].end - 1)), name)

    def test_a_hook_on_an_export_by_name_replaces_the_function(self):
        ql = self.make_ql(profile=WINE_PROFILE)
        ql.os.stdout = SimpleOutStream(1)

        seen = []

        @winsdkapi(cc=MS64, params={'text': LPCSTR})
        def puts(ql, address, params):
            seen.append(params['text'])

            return 1

        ql.os.set_api('puts', puts)

        ql.run(timeout=90_000_000)

        # the program's own puts never ran: the hook did, and nothing was written
        self.assertEqual(seen, ['Hello world!'])
        self.assertEqual(ql.os.stdout.read(), b'')
        self.assertEqual(ql.os.exit_code, 0)

    def test_enter_and_exit_hooks_watch_the_real_function(self):
        ql = self.make_ql(profile=WINE_PROFILE)
        ql.os.stdout = SimpleOutStream(1)

        events = []

        ql.os.set_api('puts', lambda ql, address, params: events.append(('enter', params, bytes(ql.mem.read(ql.arch.regs.rcx, 12)))), QL_INTERCEPT.ENTER)
        ql.os.set_api('puts', lambda ql, address, params, retval: events.append(('exit', retval)), QL_INTERCEPT.EXIT)

        ql.run(timeout=90_000_000)

        self.assertEqual([event[0] for event in events], ['enter', 'exit'])
        self.assertEqual(events[0][1:], ({}, b'Hello world!'))

        # the function did its work
        self.assertEqual(ql.os.stdout.read(), b'Hello world!\r\n')

    def test_the_syscall_trace_logs_names_arguments_and_status(self):
        ql = self.make_ql(profile={'WINE': {'enabled': 'true', 'trace_syscalls': 'true'}})
        ql.os.stdout = SimpleOutStream(1)

        with self.assertLogs(ql.log, level='INFO') as logs:
            ql.run(timeout=90_000_000)

        lines = [line for line in logs.output if 'NT syscall' in line]

        self.assertTrue(any('NtWriteFile' in line and '(0x' in line for line in lines))
        self.assertTrue(any('NtMapViewOfSection' in line and '-> 0x00000000' in line for line in lines))
        self.assertTrue(any('NtContinue' in line and 'no status' in line for line in lines))

    def test_the_clipboard_program_runs_through_wines_user32(self):
        # what the program changed in the registry in another run is not there for this one
        diff = os.path.join(WINE_ROOTFS, 'registry', 'x8664_clipboard_test.exe_diff.json')

        if os.path.exists(diff):
            os.remove(diff)

        # Wine's user32 and win32u are in the overlay, with the debug runtimes that the program imports as forwarders to the release ones
        ql = Qiling([os.path.join(WINE_ROOTFS, 'bin', 'x8664_clipboard_test.exe')], WINE_ROOTFS, verbose=QL_VERBOSE.OFF, profile=WINE_PROFILE)
        startup = ql.loader.wine_startup

        ql.run(timeout=120_000_000)

        names = [name for _, name in startup.trace]

        # it opens the clipboard, finds nothing in it, closes it and gives up: the clipboard of a new process is empty
        self.assertEqual(names[names.index('NtContinue'):][:4], ['NtContinue', 'NtUserOpenClipboard', 'NtUserGetClipboardData', 'NtUserCloseClipboard'])
        self.assertIsNone(startup.blocker)
        self.assertEqual(ql.os.exit_code, 1)

    def run_wine_program(self, name: str, *args: str, stdin: bytes = b'', fresh: bool = True, machine=None, before=None, network_allow: str = '') -> tuple:
        path = os.path.join(WINE_ROOTFS, 'bin', name)

        if not os.path.isfile(path):
            self.skipTest(f'{name} is not in the bin directory of the rootfs: copy it from usr/lib/x86_64-linux-gnu/wine/x86_64-windows of libwine')

        # what the program changed in the registry in another run is not there for this one
        diff = os.path.join(WINE_ROOTFS, 'registry', f'{name}_diff.json')

        if fresh and os.path.exists(diff):
            os.remove(diff)

        profile = WINE_PROFILE

        if machine is not None:
            # a machine file for this run
            directory = tempfile.TemporaryDirectory()
            self.addCleanup(directory.cleanup)

            with open(os.path.join(directory.name, 'machine.json'), 'w') as f:
                json.dump(machine, f)

            profile = {'WINE': {**WINE_PROFILE['WINE'], 'machine_file': os.path.join(directory.name, 'machine.json')}}

        if network_allow:
            profile = {'WINE': {**profile['WINE'], 'network_allow': network_allow}}

        ql = Qiling([path, *args], WINE_ROOTFS, verbose=QL_VERBOSE.OFF, profile=profile)
        ql.os.stdin = SimpleInStream(0)
        ql.os.stdin.write(stdin)
        ql.os.stdout = SimpleOutStream(1)

        # what a test has to set up in the emulator before the program runs
        if before is not None:
            before(ql)

        ql.run(timeout=300_000_000)

        return ql, ql.os.stdout.read()

    def test_hostname_prints_the_name_of_the_computer_through_the_console_driver(self):
        # hostname.exe of Wine: the name is in the registry, which wineboot fills in a Wine prefix, and is written with WriteConsoleW
        ql, output = self.run_wine_program('hostname.exe')

        self.assertEqual(output, ql.os.profile.get('SYSTEM', 'computername').upper().encode() + b'\r\n')
        self.assertEqual(ql.os.exit_code, 0)
        self.assertIn('NtDeviceIoControlFile', [name for _, name in ql.loader.wine_startup.trace])

    def with_files(self, **files: bytes) -> None:
        """Put files in the root directory of the rootfs for a test, and take them away after it"""

        for name, data in files.items():
            path = os.path.join(WINE_ROOTFS, name)

            with open(path, 'wb') as f:
                f.write(data)

            self.addCleanup(lambda path=path: os.path.exists(path) and os.remove(path))

    def test_find_and_findstr_search_a_file_through_the_file_system(self):
        self.with_files(**{'qlfind.txt': b'alpha\r\nbeta\r\nGamma alpha\r\n'})

        _, output = self.run_wine_program('find.exe', 'alpha', 'C:\\qlfind.txt')
        self.assertEqual(output.decode().replace('\r', '').split('\n')[:3], ['', '---------- C:\\QLFIND.TXT', 'alpha'])

        _, output = self.run_wine_program('findstr.exe', '/i', 'GAMMA', 'C:\\qlfind.txt')
        self.assertEqual(output.strip(), b'Gamma alpha')

    def test_fc_compares_two_files_and_sort_orders_one(self):
        self.with_files(**{'qlfc1.txt': b'one\r\ntwo\r\nthree\r\n', 'qlfc2.txt': b'one\r\n2\r\nthree\r\n'})

        ql, output = self.run_wine_program('fc.exe', 'C:\\qlfc1.txt', 'C:\\qlfc2.txt')

        self.assertEqual(ql.os.exit_code, 1)
        self.assertIn(b'two', output)
        self.assertIn(b'2', output)

        _, output = self.run_wine_program('sort.exe', 'C:\\qlfc1.txt')
        self.assertEqual(output.split(), [b'one', b'three', b'two'])

    def test_where_looks_in_the_path_and_xcopy_copies_a_file_with_its_time(self):
        _, output = self.run_wine_program('where.exe', 'kernel32.dll')
        self.assertEqual(output.strip(), b'C:\\Windows\\System32\\kernel32.dll')

        self.with_files(**{'qlcopy1.txt': b'copy me'})
        os.utime(os.path.join(WINE_ROOTFS, 'qlcopy1.txt'), (978307200, 978307200))
        self.addCleanup(lambda: os.path.exists(os.path.join(WINE_ROOTFS, 'qlcopy2.txt')) and os.remove(os.path.join(WINE_ROOTFS, 'qlcopy2.txt')))

        # xcopy asks whether the target is a file or a directory
        ql, output = self.run_wine_program('xcopy.exe', 'C:\\qlcopy1.txt', 'C:\\qlcopy2.txt', '/y', stdin=b'F\r\n')

        self.assertIn(b'1 file(s) copied', output)

        copy = os.path.join(WINE_ROOTFS, 'qlcopy2.txt')

        self.assertEqual(open(copy, 'rb').read(), b'copy me')
        self.assertEqual(int(os.stat(copy).st_mtime), 978307200)

    def test_whoami_gives_the_computer_and_user_names_and_the_sid_of_the_token(self):
        # WINEUSERNAME is what Wine's unix half puts in the environment for kernelbase to find the user name
        ql, output = self.run_wine_program('whoami.exe')
        profile = ql.os.profile

        self.assertEqual(output.strip().decode(), f'{profile.get("SYSTEM", "computername").upper()}\\{profile.get("USER", "username")}')

        _, output = self.run_wine_program('whoami.exe', '/user')
        self.assertIn(profile.get('USER', 'sid').encode(), output)

        _, output = self.run_wine_program('whoami.exe', '/logonid')
        self.assertTrue(output.startswith(b'S-1-5-5-0-'), output)

    def test_ping_gets_replies_from_the_loopback_and_none_from_anywhere_else(self):
        # ws2_32 starts through its unix library handle, names are resolved by the emulator, and the echo is a device control on Nsi
        ql, output = self.run_wine_program('ping.exe', 'localhost')
        text = output.decode()

        self.assertEqual(ql.os.exit_code, 0)
        self.assertIn('Pinging localhost [127.0.0.1] with 32 bytes of data:', text)
        self.assertEqual(text.count('Reply from 127.0.0.1: bytes=32 time<1ms TTL=128'), 4)
        self.assertIn('Packets: Sent = 4, Received = 4, Lost = 0 (0% loss)', text)

        _, output = self.run_wine_program('ping.exe', '10.1.2.3')
        text = output.decode()

        self.assertEqual(text.count('Request timed out.'), 4)
        self.assertIn('Packets: Sent = 4, Received = 0, Lost = 4 (100% loss)', text)

        # a name that nothing resolves
        ql, output = self.run_wine_program('ping.exe', 'nosuch.example')

        self.assertIn(b'could not find host nosuch.example', output)
        self.assertEqual(ql.os.exit_code, 1)

    def test_ipconfig_lists_the_adapters_of_the_machine_and_the_loopback(self):
        ql, output = self.run_wine_program('ipconfig.exe', '/all', machine={'adapters': [
            {'name': 'Office', 'description': 'Made Up Gigabit Adapter', 'mac': '00:11:22:33:44:55', 'address': '10.20.30.40', 'prefix': 16, 'gateway': '10.20.0.1', 'dns': ['10.20.0.2']}
        ]})
        text = output.decode()

        self.assertEqual(ql.os.exit_code, 0)
        self.assertIn('Hostname. . . . . . . . . . . . . : qilingpc', text)
        self.assertIn('Ethernet adapter Office', text)
        self.assertIn('Made Up Gigabit Adapter', text)
        self.assertIn('00-11-22-33-44-55', text)
        self.assertIn('10.20.30.40', text)
        self.assertIn('10.20.0.1', text)
        self.assertIn('127.0.0.1', text)

        # what the host has is nowhere in it
        self.assertNotIn('192.168.1.50', text)

    def test_a_program_connects_to_a_made_up_server_over_wines_ws2_32(self):
        # api_set_dll_demo.exe connects to 127.0.0.1:19090 and prints what the server says first: nothing listens until the test makes a server of it
        class Greeter(Server):
            def connected(self, connection):
                return b'hello from the made-up server'

        ql, output = self.run_wine_program('api_set_dll_demo.exe')
        self.assertIn(b'error: serverIP', output)
        self.assertEqual([(event['kind'], event['port']) for event in ql.os.network.events], [('connect', 19090)])

        ql, output = self.run_wine_program('api_set_dll_demo.exe', before=lambda ql: network_of(ql).add_server('127.0.0.1', 19090, Greeter()))

        self.assertIn(b'accepted: serverIP', output)
        self.assertIn(b'recv: hello from the made-up server', output)
        self.assertIsNone(ql.loader.wine_startup.blocker)
        self.assertEqual(ql.os.exit_code, 0)

    def test_a_program_reaches_the_host_only_where_the_profile_allows_it(self):
        # the same program, now with a real server on the host, which a rule of the profile allows
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

        try:
            server.bind(('127.0.0.1', 19090))
        except OSError:
            server.close()
            self.skipTest('port 19090 of the host is in use')

        server.listen(1)
        self.addCleanup(server.close)

        def serve() -> None:
            connection, _ = server.accept()

            with connection:
                connection.sendall(b'hello from the host')

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 10)

        ql, output = self.run_wine_program('api_set_dll_demo.exe', network_allow='tcp:127.0.0.1:19090')

        self.assertIn(b'accepted: serverIP', output)
        self.assertIn(b'recv: hello from the host', output)
        self.assertTrue(ql.os.network.events[0]['forwarded'])

        # without the rule the host's server is not reached: nothing is there in the emulator
        ql, output = self.run_wine_program('api_set_dll_demo.exe')

        self.assertIn(b'error: serverIP', output)

    def test_a_rule_of_the_profile_that_is_not_valid_stops_the_run_before_it_starts(self):
        with self.assertRaisesRegex(Exception, 'network_allow'):
            self.run_wine_program('api_set_dll_demo.exe', network_allow='example.com:80')

    def test_sc_creates_queries_starts_and_deletes_a_service_of_the_emulated_service_manager(self):
        # the service control manager is the emulator's: advapi32 would ask services.exe, over RPC. Runs of sc share what they
        # write to the registry, as runs of one program do, which is how a service made by one is there for the next
        self.run_wine_program('sc.exe', 'delete', 'QlWineSvc')

        ql, output = self.run_wine_program('sc.exe', 'create', 'QlWineSvc', 'binPath=', 'C:\\Windows\\x.sys', 'type=', 'kernel', 'start=', 'demand', fresh=False)
        self.assertEqual(ql.os.exit_code, 0)

        ql, output = self.run_wine_program('sc.exe', 'query', 'QlWineSvc', fresh=False)
        self.assertEqual(ql.os.exit_code, 0)
        self.assertIn(b'TYPE               : 1', output)
        self.assertIn(b'STATE              : 1  STOPPED', output)

        # what sc sets with ChangeServiceConfig2W is kept with the service
        ql, _ = self.run_wine_program('sc.exe', 'description', 'QlWineSvc', 'A_driver_for_a_test', fresh=False)
        self.assertEqual(ql.os.exit_code, 0)
        self.assertIn(('Description', 'A_driver_for_a_test'), [(name, value) for name, _, value in ql.os.registry_manager.values('HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services\\QlWineSvc')])

        # starting marks it running: the driver is not run
        _, output = self.run_wine_program('sc.exe', 'start', 'QlWineSvc', fresh=False)
        self.assertIn(b'STATE              : 4  RUNNING', output)

        # creating it again fails, with ERROR_SERVICE_EXISTS
        ql, _ = self.run_wine_program('sc.exe', 'create', 'QlWineSvc', 'binPath=', 'C:\\Windows\\x.sys', fresh=False)
        self.assertEqual(ql.os.exit_code, 0x431)

        ql, _ = self.run_wine_program('sc.exe', 'delete', 'QlWineSvc', fresh=False)
        self.assertEqual(ql.os.exit_code, 0)

        ql, _ = self.run_wine_program('sc.exe', 'query', 'QlWineSvc', fresh=False)
        self.assertEqual(ql.os.exit_code, 0x424)       # ERROR_SERVICE_DOES_NOT_EXIST

    def test_a_hook_sees_the_calls_the_emulator_answers_and_a_call_hook_of_the_user_takes_its_place(self):
        path = os.path.join(WINE_ROOTFS, 'bin', 'sc.exe')

        if not os.path.isfile(path):
            self.skipTest('sc.exe is not in the bin directory of the rootfs')

        def run(*hooks) -> list:
            diff = os.path.join(WINE_ROOTFS, 'registry', 'sc.exe_diff.json')

            if os.path.exists(diff):
                os.remove(diff)

            ql = Qiling([path, 'create', 'QlHookSvc', 'binPath=', 'C:\\x.sys'], WINE_ROOTFS, verbose=QL_VERBOSE.OFF, profile=WINE_PROFILE)
            seen = []

            for name, intercept, handler in hooks:
                ql.os.set_api(name, handler(seen), intercept)

            ql.run(timeout=120_000_000)

            return seen

        # watching: the emulated function is entered, with the parameters of its prototype, and returns a handle
        seen = run(('CreateServiceW', QL_INTERCEPT.ENTER, lambda seen: lambda ql, address, params: seen.append(('enter', params['lpServiceName']))),
                   ('CreateServiceW', QL_INTERCEPT.EXIT, lambda seen: lambda ql, address, params, retval: seen.append(('exit', retval != 0))))

        self.assertEqual(seen, [('enter', 'QlHookSvc'), ('exit', True)])

        # replacing: the program's own handler answers, and nothing is made
        @winsdkapi(cc=MS64, params={'hSCManager': HANDLE})
        def refuse(ql, address, params):
            return 0

        seen = run(('CreateServiceW', QL_INTERCEPT.CALL, lambda seen: refuse), ('OpenServiceW', QL_INTERCEPT.ENTER, lambda seen: lambda ql, address, params: seen.append('open')))

        self.assertEqual(seen, [])

    def test_net_start_lists_the_services_that_are_running(self):
        # net asks for the size first, and an enumeration with nothing to list would not have told it there is more
        ql, output = self.run_wine_program('net.exe', 'start')
        text = output.decode()

        self.assertEqual(ql.os.exit_code, 0)
        self.assertIn('The following services are running:', text)

        for display in ('Windows Event Log', 'DNS Client', 'Remote Procedure Call (RPC)'):
            self.assertIn(display, text)

    def test_the_machine_file_decides_which_services_run_and_what_the_registry_and_environment_hold(self):
        machine = {
            'services': [{'name': 'OnlyOne', 'display': 'The Only Service One', 'type': 'own'}, {'name': 'Asleep', 'display': 'Sleeping Service', 'running': False}],
            'add_services': [{'name': 'Late', 'display': 'Late Addition'}],
            'registry': {'HKLM\\SOFTWARE\\QlMachine': {'Owner': 'Somebody Else', 'Count': 7}},
            'environment': {'QLMADE': 'up'}
        }

        # the services that run are those of the file, and none of the default ones
        _, output = self.run_wine_program('net.exe', 'start', machine=machine)
        text = output.decode()

        self.assertIn('The Only Service One', text)
        self.assertIn('Late Addition', text)
        self.assertNotIn('Sleeping Service', text)
        self.assertNotIn('Windows Event Log', text)

        # the values of the registry, of every type there is a way to say
        _, output = self.run_wine_program('reg.exe', 'query', 'HKLM\\SOFTWARE\\QlMachine', machine=machine)

        self.assertIn(b'Owner    REG_SZ    Somebody Else', output)
        self.assertIn(b'Count    REG_DWORD    0x7', output)

        # and the environment of the program
        ql, output = self.run_wine_program('cmd.exe', stdin=b'set QLMADE\r\nexit\r\n', machine=machine)

        self.assertIn(b'QLMADE=up', output)

    def test_the_machine_has_the_processor_the_memory_the_firmware_and_the_version_that_the_file_says(self):
        machine = {
            'cpu': {'vendor': 'AuthenticAMD', 'brand': 'AMD Ryzen 7 5800X 8-Core Processor', 'family': 25, 'model': 33, 'stepping': 2, 'mhz': 3800, 'cores': 8, 'threads': 16},
            'memory': {'total_mb': 16384},
            'bios': {'vendor': 'American Megatrends International', 'product': 'B550 AORUS ELITE', 'manufacturer': 'Gigabyte Technology Co., Ltd.'},
            'os': {'product_name': 'Windows 10 Home', 'build': '19044', 'owner': 'Somebody'},
            'devices': [{'class': 'DiskDrive', 'name': 'WD Blue SN550 1TB', 'hardware_id': 'SCSI\\DiskWD_Blue_SN550_1TB', 'serial': 'WD-9'}]
        }

        # the registry has the processors, one for each logical one
        _, output = self.run_wine_program('reg.exe', 'query', 'HKLM\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\15', machine=machine)

        self.assertIn(b'AMD Ryzen 7 5800X 8-Core Processor', output)
        self.assertIn(b'AMD64 Family 25 Model 33 Stepping 2', output)
        self.assertIn(b'0xed8', output)

        _, output = self.run_wine_program('reg.exe', 'query', 'HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS', '/v', 'SystemProductName', machine=machine)
        self.assertIn(b'B550 AORUS ELITE', output)

        _, output = self.run_wine_program('reg.exe', 'query', 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', '/v', 'ProductName', machine=machine)
        self.assertIn(b'Windows 10 Home', output)

        _, output = self.run_wine_program('reg.exe', 'query', 'HKLM\\HARDWARE\\DEVICEMAP\\Scsi', '/s', machine=machine)
        self.assertIn(b'WD Blue SN550 1TB', output)
        self.assertIn(b'WD-9', output)
        self.assertNotIn(b'Samsung', output)

        # the environment says what the processor is
        _, output = self.run_wine_program('cmd.exe', stdin=b'set PROCESSOR\r\nset NUMBER\r\nexit\r\n', machine=machine)

        self.assertIn(b'PROCESSOR_IDENTIFIER=AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD', output)
        self.assertIn(b'PROCESSOR_LEVEL=25', output)
        self.assertIn(b'PROCESSOR_REVISION=2102', output)
        self.assertIn(b'NUMBER_OF_PROCESSORS=16', output)

    def test_the_shared_data_has_the_features_of_the_processor_and_the_memory_of_the_machine(self):
        ql = Qiling([os.path.join(WINE_ROOTFS, 'bin', 'x8664_hello.exe')], WINE_ROOTFS, verbose=QL_VERBOSE.OFF, profile=WINE_PROFILE)
        data = ql.os.profile.getint('OS64', 'KI_USER_SHARED_DATA')

        # the version and the architecture, the features that IsProcessorFeaturePresent reads (SSE2, 10, and NX, 12; not XSAVE, 17, which is not run), and the pages of memory
        self.assertEqual(ql.mem.read_ptr(data + 0x26c, 4), 10)
        self.assertEqual(ql.mem.read_ptr(data + 0x26a, 2), 9)
        self.assertEqual([ql.mem.read_ptr(data + 0x274 + feature, 1) for feature in (3, 6, 10, 12, 17)], [1, 1, 1, 1, 0])
        self.assertEqual(ql.mem.read_ptr(data + 0x2e8, 4), 4096 * 256)

    def test_the_clocks_of_the_shared_data_follow_the_time_of_the_machine(self):
        ql = Qiling([os.path.join(WINE_ROOTFS, 'bin', 'x8664_hello.exe')], WINE_ROOTFS, verbose=QL_VERBOSE.OFF, profile=WINE_PROFILE)
        data = ql.os.profile.getint('OS64', 'KI_USER_SHARED_DATA')
        startup = ql.loader.wine_startup

        def read(offset: int) -> int:
            low, high1, high2 = struct.unpack('<III', bytes(ql.mem.read(data + offset, 12)))
            self.assertEqual(high1, high2)

            return high1 << 32 | low

        ticks, system = read(0x320), read(0x14)

        # the machine has been up for a minute, and it is the time of now, in the 100ns units since 1601
        self.assertGreaterEqual(ticks, 60_000)
        self.assertAlmostEqual(system / 1e7, FILETIME_UNIX_EPOCH / 1e7 + time.time(), delta=5)
        self.assertEqual(ql.mem.read_ptr(data + 0x4, 4), 1 << 24)

        # when every thread waits, the clock moves ahead, and the shared data with it
        ql.os.thread_manager.clock_skew += 5_000_000_000
        startup.update_shared_time()

        self.assertGreaterEqual(read(0x320) - ticks, 5_000)
        self.assertGreaterEqual(read(0x14) - system, 49_000_000)
        self.assertGreaterEqual(read(0x8), 600_000_000 + 49_000_000)

    def test_a_machine_file_that_is_wrong_stops_the_run_before_it_starts_with_the_reason(self):
        with self.assertRaisesRegex(Exception, 'unknown entries: servics'):
            self.run_wine_program('net.exe', 'start', machine={'servics': []})

    def test_reg_reads_the_registry_the_overlay_made_for_the_prefix(self):
        _, output = self.run_wine_program('reg.exe', 'query', 'HKLM\\System\\CurrentControlSet\\Services\\Tcpip\\Parameters', '/v', 'Hostname')

        self.assertIn(b'Hostname', output)
        self.assertIn(b'REG_SZ', output)

    def test_cmd_runs_the_commands_it_reads_from_the_console(self):
        ql, output = self.run_wine_program('cmd.exe', stdin=b'echo hello\r\ndir\r\nexit\r\n')

        text = output.decode()

        # the banner and the prompt, the echo, and the listing of the root directory of the rootfs through directory queries
        self.assertIn('Microsoft Windows', text)
        self.assertIn('C:\\>hello', text)
        self.assertIn('Volume in drive C is QILING', text)
        self.assertRegex(text, r'<DIR>\s+Windows')
        self.assertIsNone(ql.loader.wine_startup.blocker)

        self.assertIn('NtQueryDirectoryFile', [name for _, name in ql.loader.wine_startup.trace])

    def test_attrib_lists_the_files_of_a_directory(self):
        ql, output = self.run_wine_program('attrib.exe')

        self.assertIn(b'C:\\', output)
        self.assertEqual(ql.os.exit_code, 0)

    def test_reg_prints_its_usage_through_the_console_driver(self):
        ql, output = self.run_wine_program('reg.exe')

        self.assertIn(b'Invalid syntax', output)
        self.assertEqual(ql.os.exit_code, 1)

    def test_the_ldr_list_of_the_process_has_the_modules_that_ntdll_loaded(self):
        ql = self.make_ql(profile=WINE_PROFILE)

        ql.run(timeout=90_000_000)

        # PEB_LDR_DATA, whose InLoadOrderModuleList is at 0x10; each LDR_DATA_TABLE_ENTRY has DllBase at 0x30 and BaseDllName at 0x58
        ldr = ql.mem.read_ptr(ql.loader.TEB.PebAddress + 0x18, 8)
        head = ldr + 0x10

        modules = {}
        entry = ql.mem.read_ptr(head, 8)

        while entry != head:
            base = ql.mem.read_ptr(entry + 0x30, 8)
            length, _, _, buffer = struct.unpack('<HHIQ', bytes(ql.mem.read(entry + 0x58, 16)))

            modules[bytes(ql.mem.read(buffer, length)).decode('utf-16le').casefold()] = base
            entry = ql.mem.read_ptr(entry, 8)

        images = {os.path.basename(image.path).casefold(): image.base for image in ql.loader.images}

        for name in ('x8664_hello.exe', 'ntdll.dll', 'kernel32.dll', 'kernelbase.dll', 'msvcrt.dll'):
            self.assertEqual(modules.get(name), images[name], name)

    def test_the_api_set_schema_is_where_the_peb_says(self):
        ql = self.make_ql(profile=WINE_PROFILE)

        # the schema of apisetschema.dll starts with its version, 6 for the namespace of Windows 10
        schema = ql.mem.read_ptr(ql.loader.TEB.PebAddress + 0x68, 8)

        self.assertNotEqual(schema, 0)
        self.assertEqual(ql.mem.read_ptr(schema, 4), 6)

    def test_the_teb_is_complete_and_does_not_reach_into_the_peb(self):
        ql = self.make_ql(profile=WINE_PROFILE)
        teb = ql.loader.TEB

        self.assertGreaterEqual(teb.PebAddress - teb.TebAddress, TEB_SIZE)

    def test_a_thread_for_ntdll_has_a_teb_and_a_stack_of_its_own_and_starts_in_ldrinitializethunk(self):
        ql = self.make_ql(profile=WINE_PROFILE)
        ntdll = ql.loader.import_address_table['ntdll.dll']

        thread = ql.loader.wine_startup.create_thread(0x1234, 0x5678, 0x20000)

        def teb(offset: int) -> int:
            return ql.mem.read_ptr(thread.teb + offset, 8)

        # the TEB points at itself and at the PEB, has the stack and names the thread
        self.assertNotEqual(thread.teb, ql.loader.TEB.TebAddress)
        self.assertEqual((teb(0x30), teb(0x60)), (thread.teb, ql.loader.TEB.PebAddress))
        self.assertEqual((teb(0x40), teb(0x48)), (ql.os.profile.getint('KERNEL', 'pid'), thread.id))
        self.assertEqual(teb(0x10) + 0x20000, teb(0x8))
        self.assertEqual(teb(0x1478), teb(0x10))
        self.assertEqual(teb(0x2c8), thread.teb + 0x290)

        # it starts in LdrInitializeThunk, with the context that continues in RtlUserThreadStart(start, argument)
        registers = thread.saved_context
        self.assertEqual((registers['rip'], registers['gsbase']), (ntdll[b'LdrInitializeThunk'], thread.teb))

        context = registers['rcx']
        self.assertTrue(teb(0x10) <= context < teb(0x8))
        self.assertEqual([ql.mem.read_ptr(context + offset, 8) for offset in (0x80, 0x88, 0xf8)], [0x1234, 0x5678, ntdll[b'RtlUserThreadStart']])

        # the stack it runs on is clear of the context
        self.assertLess(ql.mem.read_ptr(context + 0x98, 8), context)

    def test_default_mode_is_unchanged(self):
        # the stock rootfs: the default mode must keep loading the shim dlls
        rootfs = '../examples/rootfs/x8664_windows'
        ql = Qiling([os.path.join(rootfs, 'bin', 'x8664_hello.exe')], rootfs, verbose=QL_VERBOSE.OFF)

        names = {os.path.basename(image.path).casefold() for image in ql.loader.images}
        self.assertIn('kernel32.dll', names)

        ntdll = next(image for image in ql.loader.images if os.path.basename(image.path).casefold() == 'ntdll.dll')
        self.assertTrue(any(ntdll.base <= ea < ntdll.end for ea in ql.loader.import_symbols))


if __name__ == "__main__":
    unittest.main()
