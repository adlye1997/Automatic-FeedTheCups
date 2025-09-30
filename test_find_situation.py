import pymem
import pymem.process
import struct
import time
import ctypes

PROCESS_NAME = "Feed the Cups.exe"
INTERVAL = 0.2
MAX_CANDIDATES = 5000

# 连接进程
pm = pymem.Pymem(PROCESS_NAME)
process_handle = pm.process_handle
base_module = pymem.process.module_from_name(process_handle, PROCESS_NAME)
base_address = base_module.lpBaseOfDll
print(f"Base address: 0x{base_address:X}")

# 获取内存区域列表
class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", ctypes.c_ulong),
        ("RegionSize", ctypes.c_size_t),
        ("State", ctypes.c_ulong),
        ("Protect", ctypes.c_ulong),
        ("Type", ctypes.c_ulong)
    ]

MEM_COMMIT = 0x1000
PAGE_READWRITE = 0x04
PAGE_READONLY = 0x02

VirtualQueryEx = ctypes.windll.kernel32.VirtualQueryEx

def iter_memory(handle):
    address = 0
    while address < 0x7FFFFFFF_FFFFFFFF:  # x64全地址空间
        mbi = MEMORY_BASIC_INFORMATION()
        if VirtualQueryEx(handle, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
            break
        yield mbi
        address += mbi.RegionSize

# 扫描候选地址
candidates = {}
for region in iter_memory(process_handle):
    if region.State == MEM_COMMIT and (region.Protect & (PAGE_READWRITE | PAGE_READONLY)):
        try:
            data = pm.read_bytes(region.BaseAddress, region.RegionSize)
            for i in range(0, len(data) - 4, 4):
                val_bytes = data[i:i+4]
                val = struct.unpack('f', val_bytes)[0]
                if -1000 < val < 1000:
                    addr = region.BaseAddress + i
                    candidates[addr] = val
                    if len(candidates) >= MAX_CANDIDATES:
                        break
        except:
            continue
    if len(candidates) >= MAX_CANDIDATES:
        break

print(f"Initial candidates: {len(candidates)}")

# 监控变化
prev_values = candidates.copy()
while True:
    time.sleep(INTERVAL)
    for addr in list(candidates.keys()):
        try:
            cur_val = pm.read_float(addr)
            prev_val = prev_values[addr]
            if cur_val != prev_val:
                offset = addr - base_address
                prev_int = struct.unpack('I', struct.pack('f', prev_val))[0]
                cur_int  = struct.unpack('I', struct.pack('f', cur_val))[0]
                if addr != 0x7FFE02E4 and addr != 0x7FFE0320 and addr != 0x7FFE0340 and addr != 0x7FFE0368:
                    print(f"0x{addr:08X}: {prev_int:08X} -> {cur_int:08X}")
                prev_values[addr] = cur_val
        except:
            del candidates[addr]
            del prev_values[addr]
