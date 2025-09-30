import psutil
import pymem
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

def find_process_by_address(address):
    found = False
    for proc in psutil.process_iter(['pid', 'name']):
        pid = proc.info['pid']
        if pid == 0:
            continue
        try:
            pm = pymem.Pymem(pid)  # 用 PID 打开进程
            handle = pm.process_handle

            addr = 0
            mbi = MEMORY_BASIC_INFORMATION()
            while VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
                if mbi.State == MEM_COMMIT:
                    start = mbi.BaseAddress
                    end = mbi.BaseAddress + mbi.RegionSize
                    if start <= address < end:
                        print(f"[+] 地址 {hex(address)} 属于进程: {proc.info['name']} (PID={pid})")
                        print(f"[+] 进程基址: {hex(pm.process_base.lpBaseOfDll)}")
                        found = True
                        break  # 如果想找所有匹配进程，可以去掉 break
                addr += mbi.RegionSize
        except (pymem.exception.ProcessNotFound, pymem.exception.CouldNotOpenProcess, psutil.AccessDenied):
            continue
    if not found:
        print(f"[-] 没有找到包含地址 {hex(address)} 的进程")

if __name__ == "__main__":
    # 设置你要查询的内存地址
    addr_to_check = 0x270F0B50588
    find_process_by_address(addr_to_check)
