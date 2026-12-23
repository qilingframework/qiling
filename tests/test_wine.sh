#!/bin/bash

#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

# The tests of the Wine mode. Wine's DLLs are not part of the repository: build the overlay on a copy of the rootfs first,
#
#   cp -r ../examples/rootfs/x8664_windows /tmp/wine_rootfs
#   python3 ../examples/scripts/winecollector.py --wine-dir <usr/lib/x86_64-linux-gnu/wine of libwine 10.0> \
#       --rootfs /tmp/wine_rootfs --wine-version 10.0~repack-6 --nls-dir <usr/share/wine/nls> \
#       --extra-dll <usr/x86_64-w64-mingw32/lib/zlib1.dll of libz-mingw-w64> --crt-aliases \
#       --expect ../examples/scripts/wine-10.0-debian.json
#   QL_WINE_ROOTFS=/tmp/wine_rootfs ./test_wine.sh
#
# The tests of Wine's own programs (hostname.exe, reg.exe) run if they are copied into <rootfs>/bin from the same directory as the DLLs.
#
# Without QL_WINE_ROOTFS the tests that need the DLLs are skipped, with the reason; the others always run. Run it from
# tests/. PYTHONPATH makes sure that this checkout is tested, not a copy of qiling that is installed.

export PYTHONPATH=..

python3 -m unittest -v \
    test_windows_ntsyscall test_windows_ntsyscall_guest test_windows_nthandles test_windows_ntmemory \
    test_windows_ntfile test_windows_ntsection test_windows_ntregistry test_windows_ntinfo test_windows_ntlocale \
    test_windows_ntsync test_windows_ntthread test_windows_ntuser test_windows_ntconsole test_windows_ntnsi test_windows_ntnsitables test_windows_vnet test_windows_netforward test_windows_ntafd test_windows_wsunix test_windows_scm test_windows_setupdi test_windows_kusd test_windows_machine test_windows_hardware test_windows_cpuid test_wine_startup test_wine_unixside test_winecollector
