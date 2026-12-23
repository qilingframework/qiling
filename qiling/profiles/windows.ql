[OS64]
heap_address = 0x500000000
heap_size = 0x5000000
stack_address = 0x7ffffffde000
stack_size = 0x40000
image_address = 0x400000
dll_address = 0x7ffff0000000
entry_point = 0x140000000
# KI_USER_SHARED_DATA = 0xfffff78000000000
KI_USER_SHARED_DATA = 0x7ffe0000

[OS32]
heap_address = 0x5000000
heap_size = 0x5000000
stack_address = 0xfffdd000
stack_size = 0x21000
image_address = 0x400000
dll_address = 0x10000000
entry_point = 0x40000
# KI_USER_SHARED_DATA = 0xffdf0000
KI_USER_SHARED_DATA = 0x7ffe0000

[CODE]
# ram_size 0xa00000 is 10MB
ram_size = 0xa00000
load_address = 0x1000000
entry_point = 0x1000000

[WINE]
# experimental: map wine's ntdll natively and let it load the other dlls, instead of emulating
# them. requires wine's dlls in the rootfs, see examples/scripts/winecollector.py
enabled = false
# where the nls tables of wine (locale.nls, c_1252.nls...) are looked up
nlsdir = C:\Windows\System32
# log every NT syscall (name, first four arguments, status)
trace_syscalls = false
# a JSON file with what the machine has that is made up: the services that run, registry values, environment variables
# (see qiling/os/windows/machine.py and examples/scripts/wine-machine.example.json); the default machine if empty
machine_file =
# what the emulated program may really reach on the network of the host: nothing, if empty. A comma separated list of [tcp:|udp:]address[/prefix][:port],
# for example tcp:203.0.113.7:80,udp:198.51.100.0/24:53 (see qiling/os/windows/netforward.py). Everything else only sees the made-up network
network_allow =

[KERNEL]
pid = 1996
parent_pid = 0
shell_pid = 10

[MISC]
current_path = C:\

[SYSTEM]
# Major Minor ProductType
majorVersion = 10
minorVersion = 0
productType = 1
language = 1033
VER_SERVICEPACKMAJOR = 0
computername = qilingpc
permission = root

[PROCESSES]
# process active in our env -> pid
csrss.exe = 1239

[USER]
username = Qiling
sid = S-1-5-21-1844237615-4156203213-2253684033-1001
language = 1033

[PATH]
systemdrive = C:\
windir = Windows

[REGISTRY]
registry_diff = registry_diff.json

[HARDWARE]
number_processors = 5

[VOLUME]
name = Volume1
serial_number = 3224010732
type = NTFS
sectors_per_cluster = 10
bytes_per_sector = 512
number_of_free_clusters = 12345
number_of_clusters = 65536

[NETWORK]
dns_response_ip = 10.20.30.40
