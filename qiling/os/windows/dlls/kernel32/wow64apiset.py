#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

from qiling import Qiling
from qiling.os.windows.api import *
from qiling.os.windows.const import *
from qiling.os.windows.fncc import *

# BOOL IsWow64Process(
#   HANDLE hProcess,
#   PBOOL  Wow64Process
# );
@winsdkapi(cc=STDCALL, params={
    'hProcess'     : HANDLE,
    'Wow64Process' : PBOOL
})
def hook_IsWow64Process(ql: Qiling, address: int, params):
    hProcess = params["hProcess"]
    Wow64Process = params["Wow64Process"]

    # emulation is limited to a single process: accept the current process pseudo handle (-1)
    # and the value returned by GetCurrentProcess, which is the pid
    mask = (1 << ql.arch.bits) - 1
    pid = ql.os.profile.getint("KERNEL", "pid")

    if (hProcess & mask) not in (mask, pid):
        ql.os.last_error = ERROR_INVALID_HANDLE
        return 0

    # the emulated guest is never running under WOW64: a 64-bit guest is native, and a 32-bit
    # guest is emulated on top of a 32-bit OS
    ql.mem.write_ptr(Wow64Process, 0, 4)

    return 1
