#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""NtDeviceIoControlFile on the standard handles of the process, which are the console as far as Wine's kernelbase can tell.

Wine's console is a driver (condrv) that kernelbase talks to with device ioctls: the console functions (WriteConsole,
GetConsoleMode, GetConsoleScreenBufferInfo...) are one ioctl each. There is no screen: the text that is written goes to the
standard stream of the emulator, and the screen buffer is that of an empty 80x25 console. The ioctls that nothing needed yet
get STATUS_NOT_IMPLEMENTED, so that they show up as what to do next. Codes and layouts are those of Wine 10.0
(include/wine/condrv.h).
"""

import struct

from qiling import Qiling
from qiling.os.windows.const import STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_HANDLE, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS
from qiling.os.windows.nthandles import lookup_handle
from qiling.os.windows.ntfile import NtDevice, NtStandardStream, set_io_status
from qiling.os.windows.ntsyscall import NtSyscallArgs, PythonBackend

# CTL_CODE(FILE_DEVICE_CONSOLE, function, METHOD_BUFFERED, access): the function is in bits 2 to 13
FILE_DEVICE_CONSOLE = 0x50

IOCTL_CONDRV_GET_MODE       = 0
IOCTL_CONDRV_SET_MODE       = 1
IOCTL_CONDRV_READ_CONSOLE   = 10
IOCTL_CONDRV_READ_FILE      = 11
IOCTL_CONDRV_WRITE_CONSOLE  = 30
IOCTL_CONDRV_WRITE_FILE     = 31
IOCTL_CONDRV_GET_OUTPUT_INFO = 34

# console modes: ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT, ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT
INPUT_MODE = 0x7
OUTPUT_MODE = 0x3

# struct condrv_output_info: cursor size and visibility and position, buffer size, attributes of text and of pop-ups, the window,
# the largest size, the font, and the 16 colors
SCREEN_WIDTH, SCREEN_HEIGHT = 80, 25
OUTPUT_INFO = struct.pack('<18h16I', 25, 1, 0, 0, SCREEN_WIDTH, SCREEN_HEIGHT, 0x07, 0xf5, 0, 0, SCREEN_WIDTH - 1, SCREEN_HEIGHT - 1,
                          SCREEN_WIDTH, SCREEN_HEIGHT, 8, 12, 400, 0x36, *range(16))


# what answers the ioctls of the devices that are not the console, by device name: a function of the emulator and the arguments
DEVICE_IOCTLS: dict = {}


def _function(code: int) -> int:
    return (code >> 2) & 0xfff if code >> 16 == FILE_DEVICE_CONSOLE else -1


def nt_device_io_control_file(ql: Qiling, args: NtSyscallArgs) -> int:
    """NtDeviceIoControlFile(HANDLE File, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    ULONG IoControlCode, PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength)"""

    iosb, code, in_buffer, in_length, out_buffer, out_length = args[4], args[5] & 0xffffffff, args[6], args[7] & 0xffffffff, args[8], args[9] & 0xffffffff

    handle = lookup_handle(ql, args[0])

    if handle is None:
        return set_io_status(ql, iosb, STATUS_INVALID_HANDLE)

    stream = handle.obj

    # the other devices have their own functions
    if isinstance(stream, NtDevice) and stream.name in DEVICE_IOCTLS:
        return DEVICE_IOCTLS[stream.name](ql, args)

    # only the console is a device that is known here
    if not isinstance(stream, NtStandardStream):
        return set_io_status(ql, iosb, STATUS_NOT_IMPLEMENTED)

    function = _function(code)

    if function == IOCTL_CONDRV_WRITE_CONSOLE:
        text = bytes(ql.mem.read(in_buffer, in_length)).decode('utf-16le', errors='replace')
        stream.file.write(text.encode('utf-8'))

        return set_io_status(ql, iosb, STATUS_SUCCESS)

    if function == IOCTL_CONDRV_WRITE_FILE:
        stream.file.write(bytes(ql.mem.read(in_buffer, in_length)))

        return set_io_status(ql, iosb, STATUS_SUCCESS)

    # input comes from the standard input of the emulator; nothing left is the end of the file
    if function == IOCTL_CONDRV_READ_FILE:
        data = bytes(stream.file.read(out_length) or b'')

    elif function == IOCTL_CONDRV_READ_CONSOLE:
        # a line at a time, ending with CR LF as the console gives it, and what follows stays for the next read
        line = b''

        while len(line) < out_length // 2 and not line.endswith(b'\n'):
            byte = stream.file.read(1)

            if not byte:
                break

            line += bytes(byte)

        data = line.decode('utf-8', errors='replace').replace('\r\n', '\n').replace('\n', '\r\n').encode('utf-16le')[:out_length]

    elif function == IOCTL_CONDRV_GET_MODE:
        data = struct.pack('<I', INPUT_MODE if stream.name == 'stdin' else OUTPUT_MODE)

    elif function == IOCTL_CONDRV_SET_MODE:
        return set_io_status(ql, iosb, STATUS_SUCCESS)

    elif function == IOCTL_CONDRV_GET_OUTPUT_INFO:
        data = OUTPUT_INFO

    else:
        return set_io_status(ql, iosb, STATUS_NOT_IMPLEMENTED)

    if out_length < len(data):
        return set_io_status(ql, iosb, STATUS_BUFFER_TOO_SMALL)

    if function in (IOCTL_CONDRV_READ_FILE, IOCTL_CONDRV_READ_CONSOLE) and not data:
        return set_io_status(ql, iosb, STATUS_SUCCESS)

    ql.mem.write(out_buffer, data)

    return set_io_status(ql, iosb, STATUS_SUCCESS, len(data))


def register(backend: PythonBackend) -> None:
    backend.register('NtDeviceIoControlFile')(nt_device_io_control_file)
