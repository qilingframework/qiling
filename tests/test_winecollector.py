#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import hashlib
import importlib.util
import json
import os
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'examples', 'scripts', 'winecollector.py')

spec = importlib.util.spec_from_file_location('winecollector', SCRIPT)
winecollector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(winecollector)

VERSION = '10.0-test'


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class WineCollectorTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        self.wine = os.path.join(tmp.name, 'wine')
        self.rootfs = os.path.join(tmp.name, 'rootfs')
        self.sysdir = os.path.join(self.rootfs, 'Windows', 'System32')

        os.makedirs(os.path.join(self.wine, 'x86_64-windows'))
        os.makedirs(self.sysdir)

        self.files = {'ntdll.dll': b'wine ntdll', 'kernel32.dll': b'wine kernel32'}

        self.nls = os.path.join(tmp.name, 'nls')
        os.makedirs(self.nls)

        self.nls_files = {'locale.nls': b'locale table', 'c_1252.nls': b'code page'}

        for name, data in self.nls_files.items():
            self.write(os.path.join(self.nls, name), data)

        for name, data in self.files.items():
            self.write(os.path.join(self.wine, 'x86_64-windows', name), data)

    @staticmethod
    def write(path: str, data: bytes) -> None:
        with open(path, 'wb') as f:
            f.write(data)

    def read(self, *parts: str) -> bytes:
        with open(os.path.join(self.sysdir, *parts), 'rb') as f:
            return f.read()

    def collect(self, **kwargs):
        return winecollector.collect(self.wine, self.rootfs, ('ntdll.dll', 'kernel32.dll'), VERSION, **kwargs)

    def test_extra_files_are_copied_by_their_own_names_and_pinned(self):
        extra = os.path.join(self.nls, 'zlib1.dll')
        self.write(extra, b'zlib')

        manifest = self.collect(extra=[extra])

        self.assertEqual(self.read('zlib1.dll'), b'zlib')
        self.assertEqual(manifest['files']['zlib1.dll'], sha256(b'zlib'))

        # a file that is not in the pinned build stops the run
        with self.assertRaises(ValueError):
            winecollector.collect(self.wine, self.rootfs, ('ntdll.dll',), VERSION, expect={'ntdll.dll': sha256(b'wine ntdll')}, extra=[extra])

    def test_forwarder_dll_forwards_what_it_is_told_and_has_the_code_it_is_given(self):
        import pefile

        data = winecollector.forwarder_dll('ucrtbase.dll', ['strlen', '_Zeta', 'abs'], ['_CrtDbgReport'])
        pe = pefile.PE(data=data)
        pe.parse_data_directories([pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])

        symbols = {symbol.name.decode(): symbol for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols}

        # sorted names, as the loader searches them
        self.assertEqual([symbol.name.decode() for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols], sorted(symbols))

        self.assertEqual(symbols['strlen'].forwarder, b'ucrtbase.strlen')
        self.assertEqual(symbols['abs'].forwarder, b'ucrtbase.abs')

        # the function that is not a forwarder is code that returns zero
        self.assertIsNone(symbols['_CrtDbgReport'].forwarder)
        self.assertEqual(pe.get_data(symbols['_CrtDbgReport'].address, 3), b'\x31\xc0\xc3')

    def test_the_debug_runtimes_forward_to_the_release_ones(self):
        import pefile

        self.write(os.path.join(self.wine, 'x86_64-windows', 'ucrtbase.dll'), winecollector.forwarder_dll('x', ['strlen'], []))
        self.write(os.path.join(self.wine, 'x86_64-windows', 'vcruntime140.dll'), winecollector.forwarder_dll('x', ['memcpy'], []))

        manifest = winecollector.collect(self.wine, self.rootfs, ('ucrtbase.dll', 'vcruntime140.dll'), VERSION, crt_aliases=True)

        for alias, target, export in (('ucrtbased.dll', 'ucrtbase', 'strlen'), ('vcruntime140d.dll', 'vcruntime140', 'memcpy')):
            pe = pefile.PE(os.path.join(self.sysdir, alias))
            symbol = next(symbol for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols if symbol.name == export.encode())

            self.assertEqual(symbol.forwarder, f'{target}.{export}'.encode())
            self.assertEqual(manifest['files'][alias], sha256(self.read(alias)))

        # only the debug runtime of ucrt has the report functions
        pe = pefile.PE(os.path.join(self.sysdir, 'ucrtbased.dll'))
        self.assertIn(b'_CrtDbgReportW', [symbol.name for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols])

    def test_dlls_are_copied_into_system32(self):
        self.collect()

        for name, data in self.files.items():
            self.assertEqual(self.read(name), data)

    def test_existing_dll_is_replaced_whatever_its_case(self):
        self.write(os.path.join(self.sysdir, 'NTDLL.DLL'), b'shim ntdll')

        self.collect()

        self.assertEqual(sorted(n for n in os.listdir(self.sysdir) if n.casefold() == 'ntdll.dll'), ['ntdll.dll'])
        self.assertEqual(self.read('ntdll.dll'), b'wine ntdll')

    def test_stale_dll_cache_is_removed(self):
        self.write(os.path.join(self.sysdir, 'ntdll.dll.cache2'), b'cache of the shim dll')
        self.write(os.path.join(self.sysdir, 'unrelated.dll.cache2'), b'keep me')

        self.collect()

        self.assertFalse(os.path.exists(os.path.join(self.sysdir, 'ntdll.dll.cache2')))
        self.assertTrue(os.path.exists(os.path.join(self.sysdir, 'unrelated.dll.cache2')))

    def test_manifest_records_version_and_hashes(self):
        self.collect()

        with open(os.path.join(self.rootfs, 'Windows', 'wine-overlay.json')) as f:
            manifest = json.load(f)

        self.assertEqual(manifest['wine_version'], VERSION)
        self.assertEqual(manifest['files'], {name: sha256(data) for name, data in self.files.items()})

    def test_missing_dll_fails_before_anything_is_changed(self):
        self.write(os.path.join(self.sysdir, 'ntdll.dll'), b'shim ntdll')

        with self.assertRaises(FileNotFoundError) as ctx:
            winecollector.collect(self.wine, self.rootfs, ('ntdll.dll', 'nosuch.dll'), VERSION)

        self.assertIn('nosuch.dll', str(ctx.exception))
        self.assertEqual(self.read('ntdll.dll'), b'shim ntdll')

    def test_hash_mismatch_with_pinned_manifest_fails_before_anything_is_changed(self):
        pinned = {name: sha256(data) for name, data in self.files.items()}
        pinned['ntdll.dll'] = sha256(b'some other build')

        self.write(os.path.join(self.sysdir, 'ntdll.dll'), b'shim ntdll')

        with self.assertRaises(ValueError) as ctx:
            self.collect(expect=pinned)

        self.assertIn('ntdll.dll', str(ctx.exception))
        self.assertEqual(self.read('ntdll.dll'), b'shim ntdll')

    def test_matching_pinned_manifest_is_accepted(self):
        self.collect(expect={name: sha256(data) for name, data in self.files.items()})

        self.assertEqual(self.read('ntdll.dll'), b'wine ntdll')

    def test_nls_files_are_copied_next_to_the_dlls_and_recorded(self):
        self.collect(nls_dir=self.nls)

        for name, data in self.nls_files.items():
            self.assertEqual(self.read(name), data)

        with open(os.path.join(self.rootfs, 'Windows', 'wine-overlay.json')) as f:
            files = json.load(f)['files']

        self.assertEqual(files, {name: sha256(data) for name, data in {**self.files, **self.nls_files}.items()})

    def test_an_existing_nls_file_is_replaced_whatever_its_case(self):
        self.write(os.path.join(self.sysdir, 'LOCALE.NLS'), b'old table')

        self.collect(nls_dir=self.nls)

        self.assertEqual(sorted(n for n in os.listdir(self.sysdir) if n.casefold() == 'locale.nls'), ['locale.nls'])
        self.assertEqual(self.read('locale.nls'), b'locale table')

    def test_nls_files_are_checked_against_the_pinned_manifest_too(self):
        pinned = {name: sha256(data) for name, data in {**self.files, **self.nls_files}.items()}
        pinned['c_1252.nls'] = sha256(b'some other table')

        self.write(os.path.join(self.sysdir, 'locale.nls'), b'old table')

        with self.assertRaises(ValueError) as ctx:
            self.collect(nls_dir=self.nls, expect=pinned)

        self.assertIn('c_1252.nls', str(ctx.exception))
        self.assertEqual(self.read('locale.nls'), b'old table')

    def test_a_missing_nls_directory_fails_before_anything_is_changed(self):
        self.write(os.path.join(self.sysdir, 'ntdll.dll'), b'shim ntdll')

        with self.assertRaises(FileNotFoundError):
            self.collect(nls_dir=os.path.join(self.nls, 'nosuch'))

        self.assertEqual(self.read('ntdll.dll'), b'shim ntdll')

    def test_wine_dir_may_be_the_dll_directory_itself(self):
        direct = os.path.join(self.wine, 'x86_64-windows')

        winecollector.collect(direct, self.rootfs, ('ntdll.dll',), VERSION)

        self.assertEqual(self.read('ntdll.dll'), b'wine ntdll')


if __name__ == "__main__":
    unittest.main()
