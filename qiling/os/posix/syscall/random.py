#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import os

from qiling import Qiling
from qiling.os.posix.const import EFAULT, EINVAL

GRND_NONBLOCK = 0x1
GRND_RANDOM = 0x2
GRND_INSECURE = 0x4


def ql_syscall_getrandom(ql: Qiling, buf: int, buflen: int, flags: int):
    # Linux takes flags as an unsigned int even on 64-bit guests.
    flags &= 0xffffffff
    if flags & ~(GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE) or (
        flags & (GRND_RANDOM | GRND_INSECURE)
    ) == (GRND_RANDOM | GRND_INSECURE):
        return -EINVAL

    if buflen == 0:
        return 0

    if not ql.mem.is_mapped(buf, buflen):
        return -EFAULT

    data = os.urandom(buflen)
    ql.mem.write(buf, data)

    ql.log.debug(f'getrandom() CONTENT: {data.hex(" ")}')

    return len(data)
