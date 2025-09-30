import pymem
import pymem.process
from pefile_parse import parse_pe_from_bytes, print_pe_info
import struct
import time

# 1. 打开进程
process_name = "Feed the Cups.exe"  # 这里换成游戏的实际进程名
pm = pymem.Pymem(process_name)

# 2. 获取基址（以主模块为例）
module = pymem.process.module_from_name(pm.process_handle, process_name)
base_address = module.lpBaseOfDll
# print(f"基址: {hex(base_address)}")

# 3. 读取内存（这里假设你知道某个偏移量）
offset = 0x00  # 这里填你要读取的偏移
address = base_address + offset
s = pm.read_bytes(address, 2048)
# print("读取到的2048字节:", repr(s))

# 4. 解析 PE 文件头
pe = parse_pe_from_bytes(s)
print_pe_info(pe)

# 5. 读取、解析.data节内容
data_section = None
for section in pe.sections:
    if section.Name.rstrip(b'\x00') == b'.data':
        data_section = section
        break

# 假设 pm 已经初始化，base_address 已经获取
interval = 0.2  # 读取间隔，秒
prev_data_bytes = None

try:
    while True:
        if data_section:
            data_rva = data_section.VirtualAddress
            data_size = data_section.SizeOfRawData
            data_address = base_address + data_rva
            data_bytes = pm.read_bytes(data_address, data_size)

            if prev_data_bytes is None:
                # 首次打印全部数据
                for offset in range(0, len(data_bytes), 4):
                    val = struct.unpack('<I', data_bytes[offset:offset+4])[0]
                    # print(f'0x{offset:04X}: {val:08X}')
            else:
                # 对比上一轮，只打印变化的字节
                for offset in range(0, len(data_bytes), 4):
                    cur_val = struct.unpack('<I', data_bytes[offset:offset+4])[0]
                    prev_val = struct.unpack('<I', prev_data_bytes[offset:offset+4])[0]
                    if cur_val != prev_val:
                        if offset & 0xFFFFFF00 != 0x8C700:
                                if offset != 0x96C0:
                                # if offset == 0x8C784:
                                    print(f'0x{offset:04X}: {prev_val:08X} -> {cur_val:08X}')

            prev_data_bytes = data_bytes

        time.sleep(interval)

except KeyboardInterrupt:
    print("监控结束")

# 奇怪的数据地址：
# 0x97B0
# 无用的数据地址：
# 0x96C0: 应该是表示操作数
# 没有打开杯杯倒满窗口时，.data中有变化的数据地址：
# 0x8C798: 读取时一直递增
# 0x8C770: 没有打开杯杯倒满窗口时乱变
# 0x8C7F8: 同上
# 0x8C7F0: 同上
# 0x8C7B8: 同上
# 0x8C7B0: 同上
# 0x8C7A8: 同上
# 0x8C7A0: 同上
# 0x8C77C: 同上
# 0x8C778: 同上

# 没有找到位置数据
