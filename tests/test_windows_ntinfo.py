#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import os
import struct
import sys
import time
import unittest

sys.path.append("..")

import pefile

from qiling import Qiling
from qiling.const import QL_VERBOSE
from qiling.os.windows.const import (
    STATUS_BUFFER_TOO_SMALL,
    STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER,
    STATUS_NOT_IMPLEMENTED,
    STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_PENDING,
    STATUS_SUCCESS
)
from qiling.os.windows.handle import Handle, HandleManager
from qiling.os.windows.ntfile import NtFile
from qiling.os.windows.ntinfo import (
    FILE_DEVICE_DISK,
    FILE_DEVICE_IS_MOUNTED,
    FILE_FS_DEVICE_INFORMATION,
    PROCESS_BASIC_INFORMATION,
    PROCESS_VM_COUNTERS,
    PROCESS_DEBUG_PORT,
    PROCESS_EXECUTE_FLAGS,
    PROCESS_IMAGE_INFORMATION,
    SYSTEM_WINE_VERSION_INFORMATION,
    TOKEN_ELEVATION,
    TOKEN_ELEVATION_TYPE,
    TOKEN_GROUPS,
    TOKEN_INTEGRITY_LEVEL,
    TOKEN_OWNER,
    TOKEN_PRIMARY_GROUP,
    TOKEN_PRIVILEGES,
    TOKEN_SESSION_ID,
    TOKEN_TYPE,
    TOKEN_USER,
    register
)
from qiling.os.windows.machine import Machine
from qiling.os.windows.ntsyscall import NtSyscallDispatcher, NtSyscallTable, PythonBackend

NTQUERYVOLUME    = 0x60
NTQUERYSYSTEM    = 0x36
NTQUERYTOKEN     = 0x21
NTQUERYPROCESS   = 0x19
NTSETPROCESS     = 0x1c
NTOPENTOKEN      = 0x128
NTOPENTOKENEX    = 0x129
NTQUERYTIME      = 0x5a
NTQUERYCOUNTER   = 0x31

TABLE = {
    NTQUERYVOLUME  : 'NtQueryVolumeInformationFile',
    NTQUERYSYSTEM  : 'NtQuerySystemInformation',
    NTQUERYTOKEN   : 'NtQueryInformationToken',
    NTQUERYPROCESS : 'NtQueryInformationProcess',
    NTSETPROCESS   : 'NtSetInformationProcess',
    NTOPENTOKEN    : 'NtOpenProcessToken',
    NTOPENTOKENEX  : 'NtOpenProcessTokenEx',
    NTQUERYTIME    : 'NtQuerySystemTime',
    NTQUERYCOUNTER : 'NtQueryPerformanceCounter'
}

CURRENT_PROCESS = 0xffffffffffffffff
PSEUDO_TOKENS = (0xfffffffffffffffc, 0xfffffffffffffffb, 0xfffffffffffffffa)    # process, thread, effective


class NtInfoTest(unittest.TestCase):
    ROOTFS = "../examples/rootfs/x8664_windows"
    IMAGE = os.path.join(ROOTFS, 'bin', 'x8664_hello.exe')

    STACK_AT = 0x7ffffffde800     # inside the stack the loader sets up
    SCRATCH = 0x7ffffffdf000

    IOSB   = SCRATCH
    RESULT = SCRATCH + 0x10
    OUT    = SCRATCH + 0x100

    @classmethod
    def setUpClass(cls) -> None:
        cls.ql = Qiling([cls.IMAGE], cls.ROOTFS, verbose=QL_VERBOSE.OFF)

    def setUp(self) -> None:
        self.ql.os.handle_manager = HandleManager()
        self.manager = self.ql.os.handle_manager

        backend = PythonBackend()
        register(backend)
        self.dispatcher = NtSyscallDispatcher(NtSyscallTable(TABLE), backend)

        self.ql.mem.write(self.SCRATCH, b'\xcc' * 0x400)

    def syscall(self, number: int, *args: int, stack: tuple[int, ...] = ()) -> int:
        regs = self.ql.arch.regs
        regs.eax = number

        for name, value in zip(('r10', 'rdx', 'r8', 'r9'), args):
            regs.write(name, value)

        regs.rsp = self.STACK_AT

        for i, value in enumerate(stack):
            self.ql.mem.write_ptr(self.STACK_AT + 0x28 + i * 8, value)

        self.dispatcher(self.ql)

        return regs.eax

    def result_length(self) -> int:
        return self.ql.mem.read_ptr(self.RESULT, 4)

    # NtQueryVolumeInformationFile

    def file_handle(self, directory: bool = False) -> int:
        path = os.path.dirname(self.IMAGE) if directory else self.IMAGE
        handle = Handle(obj=NtFile(path, path, True, False, directory, None if directory else open(path, 'rb')))
        self.manager.append(handle)
        self.addCleanup(handle.obj.close)

        return handle.id

    def query_volume(self, handle: int, info_class: int = FILE_FS_DEVICE_INFORMATION, length: int = 8) -> int:
        return self.syscall(NTQUERYVOLUME, handle, self.IOSB, self.OUT, length, stack=(info_class,))

    def test_volume_device_information_of_files_and_directories(self):
        for directory in (False, True):
            with self.subTest(directory=directory):
                self.assertEqual(self.query_volume(self.file_handle(directory)), STATUS_SUCCESS)

                device_type, characteristics = struct.unpack('<II', bytes(self.ql.mem.read(self.OUT, 8)))

                self.assertEqual(device_type, FILE_DEVICE_DISK)
                self.assertTrue(characteristics & FILE_DEVICE_IS_MOUNTED)
                self.assertEqual(struct.unpack('<QQ', bytes(self.ql.mem.read(self.IOSB, 16))), (STATUS_SUCCESS, 8))

    def test_the_volume_has_a_label_a_serial_number_a_size_and_a_file_system(self):
        handle = self.file_handle()

        self.assertEqual(self.query_volume(handle, 1, 0x40), STATUS_SUCCESS)
        _, serial, label_length, objects = struct.unpack('<QIIBx', bytes(self.ql.mem.read(self.OUT, 18)))
        self.assertEqual((serial, bytes(self.ql.mem.read(self.OUT + 18, label_length)).decode('utf-16le')), (0x1234abcd, 'QILING'))

        self.assertEqual(self.query_volume(handle, 3, 0x18), STATUS_SUCCESS)
        total, free, sectors, size = struct.unpack('<QQII', bytes(self.ql.mem.read(self.OUT, 24)))
        self.assertEqual((sectors * size, 0 < free < total), (4096, True))

        self.assertEqual(self.query_volume(handle, 7, 0x20), STATUS_SUCCESS)
        self.assertEqual(struct.unpack('<QQQII', bytes(self.ql.mem.read(self.OUT, 32)))[:2], (total, free))

        self.assertEqual(self.query_volume(handle, 5, 0x20), STATUS_SUCCESS)
        attributes, longest, name_length = struct.unpack('<III', bytes(self.ql.mem.read(self.OUT, 12)))
        self.assertEqual((longest, bytes(self.ql.mem.read(self.OUT + 12, name_length)).decode('utf-16le')), (255, 'NTFS'))

    def test_volume_information_rejects_bad_requests(self):
        handle = self.file_handle()
        plain = Handle(obj='not a file')
        self.manager.append(plain)

        self.assertEqual(self.query_volume(handle, length=4), STATUS_INFO_LENGTH_MISMATCH)
        self.assertEqual(self.query_volume(0x1234), STATUS_INVALID_HANDLE)
        self.assertEqual(self.query_volume(plain.id), STATUS_OBJECT_TYPE_MISMATCH)

        # a class that exists but is not answered, and one that does not exist
        self.assertEqual(self.query_volume(handle, info_class=2), STATUS_NOT_IMPLEMENTED)
        self.assertEqual(self.query_volume(handle, info_class=0x7f), STATUS_INVALID_INFO_CLASS)

    # NtQuerySystemInformation

    def test_the_wine_only_system_information_class_is_unknown_to_the_system(self):
        status = self.syscall(NTQUERYSYSTEM, SYSTEM_WINE_VERSION_INFORMATION, self.OUT, 0x100, self.RESULT)

        self.assertEqual(status, STATUS_INVALID_INFO_CLASS)

    # NtQueryInformationToken

    def query_token(self, handle: int, info_class: int, length: int = 0x100) -> int:
        return self.syscall(NTQUERYTOKEN, handle, info_class, self.OUT, length, stack=(self.RESULT,))

    def test_basic_system_information_describes_the_machine_the_profile_does(self):
        self.assertEqual(self.syscall(NTQUERYSYSTEM, 0, self.OUT, 0x40, self.RESULT), STATUS_SUCCESS)
        self.assertEqual(self.result_length(), 0x40)

        values = struct.unpack('<IIIIIIQQQQB7x', bytes(self.ql.mem.read(self.OUT, 0x40)))
        processors = self.ql.os.profile.getint('HARDWARE', 'number_processors')

        self.assertEqual(values[2], 0x1000)
        self.assertEqual(values[6:], (0x10000, 0x10000, 0x7ffffffeffff, (1 << processors) - 1, processors))

        self.assertEqual(self.syscall(NTQUERYSYSTEM, 0, self.OUT, 0x3f, self.RESULT), STATUS_INFO_LENGTH_MISMATCH)

    def test_cpu_information_is_amd64_with_the_processors_of_the_profile(self):
        self.assertEqual(self.syscall(NTQUERYSYSTEM, 1, self.OUT, 12, self.RESULT), STATUS_SUCCESS)

        architecture, level, _, processors, features = struct.unpack('<HHHHI', bytes(self.ql.mem.read(self.OUT, 12)))

        self.assertEqual((architecture, processors), (9, self.ql.os.profile.getint('HARDWARE', 'number_processors')))
        self.assertTrue(features & 0x10000)    # SSE2, which every x86-64 CPU has
        self.assertFalse(features & 0x800000)  # XSAVE, which is not emulated

        self.assertEqual(self.syscall(NTQUERYSYSTEM, 1, self.OUT, 8, self.RESULT), STATUS_INFO_LENGTH_MISMATCH)

    def test_the_time_of_day_has_the_boot_time_before_the_current_time(self):
        before = 116444736000000000 + int(time.time() * 10_000_000)

        self.assertEqual(self.syscall(NTQUERYSYSTEM, 3, self.OUT, 48, self.RESULT), STATUS_SUCCESS)

        boot, current, bias, zone_id, _, _, _ = struct.unpack('<QQqIIQQ', bytes(self.ql.mem.read(self.OUT, 48)))

        self.assertTrue(before - 10_000_000 <= current <= before + 100_000_000)
        self.assertEqual((current - boot, bias), (3600 * 10_000_000, 0))

    def set_machine(self, **sections) -> None:
        self.ql.os.machine = Machine.from_dict(sections)
        self.addCleanup(lambda: delattr(self.ql.os, 'machine'))

    def test_the_memory_the_processors_and_the_processor_are_those_of_the_machine(self):
        self.set_machine(cpu={'family': 25, 'model': 33, 'stepping': 2, 'cores': 4, 'threads': 8, 'vendor': 'AuthenticAMD'}, memory={'total_mb': 16384})

        self.assertEqual(self.syscall(NTQUERYSYSTEM, 0, self.OUT, 0x40, self.RESULT), STATUS_SUCCESS)
        values = struct.unpack('<IIIIIIQQQQB7x', bytes(self.ql.mem.read(self.OUT, 0x40)))

        self.assertEqual((values[2], values[3], values[5]), (0x1000, 16384 * 256, 16384 * 256 - 1))
        self.assertEqual(values[6:], (0x10000, 0x10000, 0x7ffffffeffff, 0xff, 8))

        # architecture, level (the family), revision (model and stepping), and the number of processors
        self.assertEqual(self.syscall(NTQUERYSYSTEM, 1, self.OUT, 12, self.RESULT), STATUS_SUCCESS)
        architecture, level, revision, processors, _ = struct.unpack('<HHHHI', bytes(self.ql.mem.read(self.OUT, 12)))

        self.assertEqual((architecture, level, revision, processors), (9, 25, 0x2102, 8))

    def test_the_performance_information_has_the_memory_that_there_is_and_what_is_available(self):
        self.set_machine(memory={'total_mb': 8192})

        self.assertEqual(self.syscall(NTQUERYSYSTEM, 2, self.OUT, 0x138, self.RESULT), STATUS_SUCCESS)
        available, committed, limit, peak = struct.unpack('<IIII', bytes(self.ql.mem.read(self.OUT + 0x2c, 16)))
        pages = 8192 * 256

        self.assertTrue(0 < committed < available + committed <= pages < limit)
        self.assertEqual(self.result_length(), 0x138)

    def test_the_smbios_table_is_given_whole_or_the_room_it_needs_is_told(self):
        self.set_machine(bios={'vendor': 'Made Up BIOS Inc.'})

        # SYSTEM_FIRMWARE_TABLE_INFORMATION: the provider (RSMB), what to do (get), the table, and the room
        def firmware(action: int, room: int) -> int:
            self.ql.mem.write(self.OUT, struct.pack('<IIII', 0x52534d42, action, 0, room - 16))

            return self.syscall(NTQUERYSYSTEM, 76, self.OUT, room, self.RESULT)

        self.assertEqual(firmware(1, 16), STATUS_BUFFER_TOO_SMALL)
        needed = self.result_length()

        self.assertEqual(firmware(1, needed), STATUS_SUCCESS)

        table = bytes(self.ql.mem.read(self.OUT + 16, needed - 16))
        self.assertEqual(table[1:3], bytes([3, 2]))
        self.assertIn(b'Made Up BIOS Inc.', table)
        self.assertEqual(self.ql.mem.read_ptr(self.OUT + 12, 4), needed - 16)

        # the tables that there are: the one
        self.assertEqual(firmware(0, 32), STATUS_SUCCESS)
        self.assertEqual(self.ql.mem.read_ptr(self.OUT + 16, 4), 0)

        # a provider that is not there, and a request that is not one
        self.ql.mem.write(self.OUT, struct.pack('<IIII', 0x41435049, 1, 0, 16))
        self.assertEqual(self.syscall(NTQUERYSYSTEM, 76, self.OUT, 32, self.RESULT), STATUS_NOT_IMPLEMENTED)

        self.assertEqual(firmware(9, 32), STATUS_INVALID_PARAMETER)
        self.assertEqual(self.syscall(NTQUERYSYSTEM, 76, self.OUT, 8, self.RESULT), STATUS_INFO_LENGTH_MISMATCH)

    def test_the_virtual_memory_counters_of_the_process_are_of_the_two_sizes_that_there_are(self):
        self.assertEqual(self.query_process(PROCESS_VM_COUNTERS, length=96), STATUS_SUCCESS)
        self.assertEqual(self.result_length(), 96)

        # the working set is not more than the address space
        peak, size = struct.unpack('<QQ', bytes(self.ql.mem.read(self.OUT, 16)))
        working_set = self.ql.mem.read_ptr(self.OUT + 32, 8)
        self.assertTrue(0 < working_set < size <= peak)

        self.assertEqual(self.query_process(PROCESS_VM_COUNTERS, length=88), STATUS_SUCCESS)
        self.assertEqual(self.result_length(), 88)

        self.assertEqual(self.query_process(PROCESS_VM_COUNTERS, length=40), STATUS_INFO_LENGTH_MISMATCH)

    def test_the_volume_is_the_size_and_has_the_label_that_the_machine_says(self):
        self.set_machine(volume={'label': 'Windows', 'serial': '1A2B3C4D', 'size_gb': 100, 'free_gb': 40})
        handle = self.file_handle()

        self.assertEqual(self.query_volume(handle, 1, 0x40), STATUS_SUCCESS)
        _, serial, label_length, _ = struct.unpack('<QIIBx', bytes(self.ql.mem.read(self.OUT, 18)))
        self.assertEqual((serial, bytes(self.ql.mem.read(self.OUT + 18, label_length)).decode('utf-16le')), (0x1a2b3c4d, 'Windows'))

        self.assertEqual(self.query_volume(handle, 3, 0x18), STATUS_SUCCESS)
        total, free, sectors, size = struct.unpack('<QQII', bytes(self.ql.mem.read(self.OUT, 24)))
        self.assertEqual((total * sectors * size, free * sectors * size), (100 << 30, 40 << 30))

    def test_the_time_zone_is_utc(self):
        self.assertEqual(self.syscall(NTQUERYSYSTEM, 102, self.OUT, 432, self.RESULT), STATUS_SUCCESS)

        bias, standard, _, _, daylight, _, _, key, disabled = struct.unpack('<i64s16si64s16si256sB3x', bytes(self.ql.mem.read(self.OUT, 432)))

        self.assertEqual((bias, standard[:6], daylight[:6], key[:6], disabled), (0, 'UTC'.encode('utf-16le'), 'UTC'.encode('utf-16le'), 'UTC'.encode('utf-16le'), 0))
        self.assertEqual(self.syscall(NTQUERYSYSTEM, 102, self.OUT, 100, self.RESULT), STATUS_INFO_LENGTH_MISMATCH)

    def test_the_system_time_is_now_as_a_filetime(self):
        before = 116444736000000000 + int(time.time() * 10_000_000)

        self.assertEqual(self.syscall(NTQUERYTIME, self.OUT), STATUS_SUCCESS)

        after = 116444736000000000 + int(time.time() * 10_000_000)

        self.assertTrue(before - 10_000_000 <= self.ql.mem.read_ptr(self.OUT, 8) <= after)

    def test_the_performance_counter_goes_on_and_counts_ten_million_a_second(self):
        self.assertEqual(self.syscall(NTQUERYCOUNTER, self.OUT, self.OUT + 8), STATUS_SUCCESS)
        first = self.ql.mem.read_ptr(self.OUT, 8)

        self.assertEqual(self.ql.mem.read_ptr(self.OUT + 8, 8), 10_000_000)

        self.assertEqual(self.syscall(NTQUERYCOUNTER, self.OUT, 0), STATUS_SUCCESS)
        self.assertGreaterEqual(self.ql.mem.read_ptr(self.OUT, 8), first)

    def test_token_user_is_the_sid_of_the_current_user(self):
        sid_text = self.ql.os.profile.get('USER', 'sid')
        numbers = [int(part) for part in sid_text.split('-')[1:]]
        revision, authority, subauthorities = numbers[0], numbers[1], numbers[2:]

        expected = struct.pack('>BB', revision, len(subauthorities)) + authority.to_bytes(6, 'big') + b''.join(struct.pack('<I', n) for n in subauthorities)

        for token in PSEUDO_TOKENS:
            with self.subTest(token=hex(token)):
                self.assertEqual(self.query_token(token, TOKEN_USER), STATUS_SUCCESS)

                sid_pointer, attributes = struct.unpack('<QI', bytes(self.ql.mem.read(self.OUT, 12)))

                self.assertEqual(sid_pointer, self.OUT + 16)
                self.assertEqual(bytes(self.ql.mem.read(sid_pointer, len(expected))), expected)
                self.assertEqual(self.result_length(), 16 + len(expected))

    def sid_at(self, address: int) -> str:
        revision, count = struct.unpack('<BB', bytes(self.ql.mem.read(address, 2)))
        authority = int.from_bytes(bytes(self.ql.mem.read(address + 2, 6)), 'big')
        subauthorities = struct.unpack(f'<{count}I', bytes(self.ql.mem.read(address + 8, 4 * count)))

        return '-'.join(['S', str(revision), str(authority), *map(str, subauthorities)])

    def test_the_groups_of_the_token_are_pointers_to_sids_that_follow_them(self):
        self.assertEqual(self.query_token(PSEUDO_TOKENS[0], TOKEN_GROUPS, 0x200), STATUS_SUCCESS)

        count = self.ql.mem.read_ptr(self.OUT, 4)
        groups = [(self.sid_at(self.ql.mem.read_ptr(self.OUT + 8 + 16 * i, 8)), self.ql.mem.read_ptr(self.OUT + 16 + 16 * i, 4)) for i in range(count)]

        sids = dict(groups)

        self.assertEqual(sids['S-1-1-0'], 0x7)
        self.assertTrue(sids['S-1-5-32-544'] & 0x8)         # the administrators own what the user makes
        self.assertEqual([attributes for sid, attributes in groups if attributes & 0xc0000000 == 0xc0000000], [sids['S-1-5-5-0-1000001']])

        # the room the information needs is told when there is not enough
        self.assertEqual(self.query_token(PSEUDO_TOKENS[0], TOKEN_GROUPS, 8), STATUS_BUFFER_TOO_SMALL)
        self.assertGreater(self.result_length(), 8 + 16 * count)

    def test_the_privileges_of_an_administrator_with_only_the_change_notification_enabled(self):
        self.assertEqual(self.query_token(PSEUDO_TOKENS[0], TOKEN_PRIVILEGES, 0x100), STATUS_SUCCESS)

        count = self.ql.mem.read_ptr(self.OUT, 4)
        privileges = [struct.unpack('<QI', bytes(self.ql.mem.read(self.OUT + 4 + 12 * i, 12))) for i in range(count)]

        self.assertEqual([luid for luid, attributes in privileges if attributes & 2], [23])    # SeChangeNotifyPrivilege

    def test_the_owner_the_primary_group_the_type_and_the_session(self):
        user = self.ql.os.profile.get('USER', 'sid')

        self.assertEqual(self.query_token(PSEUDO_TOKENS[0], TOKEN_OWNER), STATUS_SUCCESS)
        self.assertEqual(self.sid_at(self.ql.mem.read_ptr(self.OUT, 8)), user)

        # the group of the users of the domain of the user: the same up to its last part
        self.assertEqual(self.query_token(PSEUDO_TOKENS[0], TOKEN_PRIMARY_GROUP), STATUS_SUCCESS)
        self.assertEqual(self.sid_at(self.ql.mem.read_ptr(self.OUT, 8)), user.rsplit('-', 1)[0] + '-513')

        self.assertEqual(self.query_token(PSEUDO_TOKENS[0], TOKEN_TYPE, 4), STATUS_SUCCESS)
        self.assertEqual(self.ql.mem.read_ptr(self.OUT, 4), 1)

        self.assertEqual(self.query_token(PSEUDO_TOKENS[0], TOKEN_SESSION_ID, 4), STATUS_SUCCESS)
        self.assertEqual(self.ql.mem.read_ptr(self.OUT, 4), 1)

        self.assertEqual(self.query_token(PSEUDO_TOKENS[0], TOKEN_INTEGRITY_LEVEL), STATUS_SUCCESS)
        self.assertEqual((self.sid_at(self.ql.mem.read_ptr(self.OUT, 8)), self.ql.mem.read_ptr(self.OUT + 8, 4)), ('S-1-16-12288', 0x60))

    def test_a_token_that_was_opened_answers_like_the_pseudo_handles(self):
        handles = []

        for opened in (lambda: self.syscall(NTOPENTOKEN, CURRENT_PROCESS, 8, self.OUT + 0x80), lambda: self.syscall(NTOPENTOKENEX, CURRENT_PROCESS, 8, 0, self.OUT + 0x80)):
            self.assertEqual(opened(), STATUS_SUCCESS)

            handles.append(self.ql.mem.read_ptr(self.OUT + 0x80, 8))

        for handle in handles:
            self.assertEqual(self.syscall(NTQUERYTOKEN, handle, TOKEN_ELEVATION, self.OUT, 4, stack=(self.RESULT,)), STATUS_SUCCESS)
            self.assertEqual(self.ql.mem.read_ptr(self.OUT, 4), 1)

        self.assertEqual(self.syscall(NTOPENTOKEN, 0x4321, 8, self.RESULT), STATUS_INVALID_HANDLE)

        # a handle that is not a token is not accepted
        other = Handle(obj=object())
        self.manager.append(other)

        self.assertEqual(self.syscall(NTQUERYTOKEN, other.id, TOKEN_ELEVATION, self.OUT, 4, stack=(self.RESULT,)), STATUS_INVALID_HANDLE)

    def test_token_elevation_describes_an_elevated_user(self):
        self.assertEqual(self.query_token(PSEUDO_TOKENS[2], TOKEN_ELEVATION_TYPE), STATUS_SUCCESS)
        self.assertEqual(self.ql.mem.read_ptr(self.OUT, 4), 2)      # TokenElevationTypeFull

        self.assertEqual(self.query_token(PSEUDO_TOKENS[2], TOKEN_ELEVATION), STATUS_SUCCESS)
        self.assertEqual(self.ql.mem.read_ptr(self.OUT, 4), 1)

    def test_token_information_rejects_bad_requests(self):
        self.assertEqual(self.query_token(PSEUDO_TOKENS[0], TOKEN_USER, length=8), STATUS_BUFFER_TOO_SMALL)
        self.assertGreater(self.result_length(), 8)

        self.assertEqual(self.query_token(PSEUDO_TOKENS[0], 0x7f), STATUS_INVALID_INFO_CLASS)
        self.assertEqual(self.query_token(0x1234, TOKEN_USER), STATUS_INVALID_HANDLE)

    # NtQueryInformationProcess and NtSetInformationProcess

    def query_process(self, info_class: int, length: int = 0x100, process: int = CURRENT_PROCESS) -> int:
        return self.syscall(NTQUERYPROCESS, process, info_class, self.OUT, length, stack=(self.RESULT,))

    def test_image_information_comes_from_the_executable(self):
        pe = pefile.PE(self.IMAGE, fast_load=True)
        optional = pe.OPTIONAL_HEADER

        self.assertEqual(self.query_process(PROCESS_IMAGE_INFORMATION, length=0x40), STATUS_SUCCESS)
        self.assertEqual(self.result_length(), 0x40)

        (transfer, zero_bits, max_stack, committed_stack, subsystem, minor_subsystem, major_subsystem, major_os, minor_os,
         characteristics, dll_characteristics, machine, contains_code, flags, loader_flags, file_size, checksum) = struct.unpack(
            '<QI4xQQIHHHHHHHBBIII', bytes(self.ql.mem.read(self.OUT, 0x40)))

        self.assertEqual(transfer, self.ql.loader.pe_image_address + optional.AddressOfEntryPoint)
        self.assertEqual((max_stack, committed_stack), (optional.SizeOfStackReserve, optional.SizeOfStackCommit))
        self.assertEqual((subsystem, major_subsystem, minor_subsystem), (optional.Subsystem, optional.MajorSubsystemVersion, optional.MinorSubsystemVersion))
        self.assertEqual((major_os, minor_os), (optional.MajorOperatingSystemVersion, optional.MinorOperatingSystemVersion))
        self.assertEqual((characteristics, dll_characteristics, machine), (pe.FILE_HEADER.Characteristics, optional.DllCharacteristics, pe.FILE_HEADER.Machine))
        self.assertEqual((file_size, checksum, loader_flags), (os.path.getsize(self.IMAGE), optional.CheckSum, optional.LoaderFlags))
        self.assertTrue(contains_code)

    def test_basic_information_agrees_with_the_peb_and_the_profile(self):
        self.assertEqual(self.query_process(PROCESS_BASIC_INFORMATION, length=0x30), STATUS_SUCCESS)
        self.assertEqual(self.result_length(), 0x30)

        exit_status, peb, affinity, priority, pid, parent = struct.unpack('<I4xQQI4xQQ', bytes(self.ql.mem.read(self.OUT, 0x30)))
        kernel = self.ql.os.profile['KERNEL']

        self.assertEqual(exit_status, STATUS_PENDING)
        self.assertEqual(peb, self.ql.loader.TEB.PebAddress)
        self.assertEqual(self.ql.mem.read_ptr(self.ql.loader.TEB.TebAddress + 0x60, 8), peb)
        self.assertEqual(affinity, (1 << self.ql.os.profile.getint('HARDWARE', 'number_processors')) - 1)
        self.assertEqual((pid, parent), (kernel.getint('pid'), kernel.getint('parent_pid')))

        self.assertEqual(self.query_process(PROCESS_BASIC_INFORMATION, length=0x20), STATUS_INFO_LENGTH_MISMATCH)

    def test_the_process_is_not_being_debugged(self):
        self.assertEqual(self.query_process(PROCESS_DEBUG_PORT, length=8), STATUS_SUCCESS)

        self.assertEqual(self.ql.mem.read_ptr(self.OUT, 8), 0)

    def test_execute_flags_are_kept(self):
        self.ql.mem.write_ptr(self.OUT, 0x2a, 4)

        self.assertEqual(self.syscall(NTSETPROCESS, CURRENT_PROCESS, PROCESS_EXECUTE_FLAGS, self.OUT, 4), STATUS_SUCCESS)

        self.ql.mem.write_ptr(self.OUT, 0, 4)
        self.assertEqual(self.query_process(PROCESS_EXECUTE_FLAGS, length=4), STATUS_SUCCESS)

        self.assertEqual(self.ql.mem.read_ptr(self.OUT, 4), 0x2a)

    def test_process_information_rejects_bad_requests(self):
        self.assertEqual(self.query_process(PROCESS_IMAGE_INFORMATION, length=0x10), STATUS_INFO_LENGTH_MISMATCH)
        self.assertEqual(self.query_process(PROCESS_DEBUG_PORT, process=0x4321), STATUS_INVALID_HANDLE)
        self.assertEqual(self.query_process(0x7f), STATUS_INVALID_INFO_CLASS)

        self.assertEqual(self.syscall(NTSETPROCESS, CURRENT_PROCESS, PROCESS_EXECUTE_FLAGS, self.OUT, 2), STATUS_INFO_LENGTH_MISMATCH)
        self.assertEqual(self.syscall(NTSETPROCESS, 0x4321, PROCESS_EXECUTE_FLAGS, self.OUT, 4), STATUS_INVALID_HANDLE)
        self.assertEqual(self.syscall(NTSETPROCESS, CURRENT_PROCESS, 0x7f, self.OUT, 4), STATUS_INVALID_INFO_CLASS)


if __name__ == "__main__":
    unittest.main()
