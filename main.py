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

# if data_section:
#     data_rva = data_section.VirtualAddress
#     data_size = data_section.SizeOfRawData
#     data_address = base_address + data_rva
#     data_bytes = pm.read_bytes(data_address, data_size)

#     start_index = 128  # 每个整数4字节
#     start_byte = start_index * 4
#     int_count = min(2048, len(data_bytes[start_byte:]) // 4)  # 取前 2048 个 4 字节整数
#     int_list = struct.unpack('<' + 'I' * int_count, data_bytes[start_byte:start_byte + int_count * 4])

#     per_line = 8
#     print(f".data 节内容（前 {int_count} 个4字节整数，十六进制显示）:")

#     for i in range(0, int_count, per_line):
#         chunk = int_list[i:i+per_line]
#         offset = i * 4 + start_byte
#         hex_values = ' '.join(f'{x:08X}' for x in chunk)  # 每个值加双引号并逗号分隔
#         print(f'"0x{offset:04X}: {hex_values}",')
# else:
#     print("未找到 .data 节")