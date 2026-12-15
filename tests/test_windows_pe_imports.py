#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""Regression tests for PE import-directory name handling in the loader.

Some binaries -- packers such as MPRESS being the usual suspects -- write
import descriptors whose DLL name omits the file extension (``KERNEL32``
instead of ``KERNEL32.dll``).  This is legal PE: the real Windows loader
appends the extension when it resolves the import.  The qiling loader keys
``import_address_table`` on the canonical basename, so an extension-less
descriptor used to raise ``KeyError``.

The fixtures below are derived at run time from the hello-world binaries
shipped in the rootfs, so no patched PE needs to be committed.
"""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.append("..")
from qiling import Qiling
from qiling.const import QL_VERBOSE
from qiling.extensions import pipe

try:
    import pefile
except ImportError:  # pragma: no cover
    pefile = None


ARCHES = (
    ("x86_windows", "x86_hello.exe"),
    ("x8664_windows", "x8664_hello.exe"),
)


def strip_dll_extension(src: str, dst: str) -> list:
    """Rewrite every import descriptor in *src* without its ``.dll`` suffix.

    The import names are addressed through the data directory, so the patch
    keeps the name field the same length (NUL padded) and the file layout
    untouched.  Returns the list of renamed DLLs.
    """
    pe = pefile.PE(src)
    data = bytearray(open(src, "rb").read())
    renamed = []

    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        name = entry.dll
        if not name.lower().endswith(b".dll"):
            continue

        offset = data.find(name + b"\x00")
        if offset < 0:
            continue

        short = name[:-4]
        data[offset:offset + len(name) + 1] = short + b"\x00" * (len(name) + 1 - len(short))
        renamed.append(name.decode())

    if not renamed:
        raise unittest.SkipTest(f"no .dll import descriptors found in {src}")

    with open(dst, "wb") as fd:
        fd.write(bytes(data))

    return renamed


class PeImportTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.rootfs_dir = os.path.abspath(os.path.join("..", "examples", "rootfs"))

    def _run(self, rootfs, binary):
        """Run *binary* and return the text it wrote to stdout.

        Note the buffer is kept locally: the OS object may rebind
        ``ql.os.stdout`` while tearing down, so reading it back afterwards
        is not reliable.
        """
        ql = Qiling([binary], rootfs, verbose=QL_VERBOSE.DEFAULT, multithread=False)
        out = pipe.SimpleStringBuffer()
        ql.os.stdout = out
        ql.run()
        data = out.read()
        del ql
        return data

    def test_hello_world(self):
        """Baseline: the unmodified hello-world binary still runs."""
        for arch, binary in ARCHES:
            with self.subTest(arch=arch):
                data = self._run(
                    os.path.join(self.rootfs_dir, arch),
                    os.path.join(self.rootfs_dir, arch, "bin", binary),
                )
                self.assertIn(b"Hello world!", data)

    @unittest.skipIf(pefile is None, "pefile is not installed")
    def test_extensionless_import_names(self):
        """Import descriptors without a ``.dll`` extension still bind."""
        for arch, binary in ARCHES:
            with self.subTest(arch=arch):
                rootfs = os.path.join(self.rootfs_dir, arch)
                src = os.path.join(rootfs, "bin", binary)
                # the fixture has to live inside the rootfs: the emulated
                # GetModuleFileNameA maps the image path back into it
                tmpdir = tempfile.mkdtemp(prefix="qiling_pe_imports_", dir=rootfs)
                dst = os.path.join(tmpdir, f"{arch}_packed.exe")
                renamed = strip_dll_extension(src, dst)
                self.assertTrue(renamed)

                try:
                    data = self._run(rootfs, dst)
                    self.assertIn(b"Hello world!", data)
                finally:
                    shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()