import pymem
import struct
import ctypes
from ctypes import wintypes

# Windows API 函数和常量
MEM_COMMIT = 0x1000
PAGE_READWRITE = 0x04
PAGE_READONLY = 0x02
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", wintypes.LPVOID),
        ("AllocationBase", wintypes.LPVOID),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]

VirtualQueryEx = ctypes.windll.kernel32.VirtualQueryEx
ReadProcessMemory = ctypes.windll.kernel32.ReadProcessMemory

def search_float_in_process(process_name, target_float):
    pm = pymem.Pymem(process_name)
    process_handle = pm.process_handle
    target_bytes = struct.pack("<f", target_float)

    print(f"[+] Attached to {process_name}")
    print(f"[+] Searching for float value: {target_float}")

    addr = 0
    mbi = MEMORY_BASIC_INFORMATION()
    found_addresses = []

    while VirtualQueryEx(process_handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        if mbi.State == MEM_COMMIT and mbi.Protect in (PAGE_READWRITE, PAGE_READONLY, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE):
            try:
                buffer = ctypes.create_string_buffer(mbi.RegionSize)
                bytesRead = ctypes.c_size_t()
                if ReadProcessMemory(process_handle, ctypes.c_void_p(mbi.BaseAddress), buffer, mbi.RegionSize, ctypes.byref(bytesRead)):
                    chunk = buffer.raw
                    offset = 0
                    while True:
                        idx = chunk.find(target_bytes, offset)
                        if idx == -1:
                            break
                        found_addr = mbi.BaseAddress + idx
                        found_addresses.append(found_addr)
                        offset = idx + 1
            except:
                pass
        addr += mbi.RegionSize

    if found_addresses:
        print(f"[+] 找到 {len(found_addresses)} 个匹配地址:")
        # initial_a = 0
        for a in found_addresses:
            # if initial_a == 0:
            #     initial_a = 1
            # elif initial_a == 1:
            #     initial_a = a
            print(hex(a))
            # print(hex(a-initial_a+0x270F0B50588))
    else:
        print("[-] 没有找到匹配的地址")

if __name__ == "__main__":
    search_float_in_process("Feed the Cups.exe", 819.3009033)
