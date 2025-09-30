import struct

def parse_memory(hex_lines):
    """
    将你提供的内存十六进制 dump 转成整数列表
    hex_lines: list[str] 每行形如 '0x0000: 00010028 00000025 ...'
    返回 list[int]
    """
    data = []
    for line in hex_lines:
        parts = line.split(':', 1)
        if len(parts) < 2:
            continue
        values = parts[1].strip().split()
        for v in values:
            data.append(int(v, 16))
    return data

def diff_memory(data1, data2):
    """
    比较两次内存数据，打印不同的地址和值
    """
    assert len(data1) == len(data2), "两次数据长度不一致"
    print("变化的内存地址及值 (十六进制表示):")
    for i, (v1, v2) in enumerate(zip(data1, data2)):
        if v1 != v2:
            addr = i * 4  # 每个整数占4字节
            print(f"0x{addr:04X}: {v1:#010X} -> {v2:#010X}")

# 示例用法：
# 假设你把第一次 dump 保存为 first_dump_lines，第二次 dump 保存为 second_dump_lines
first_dump_lines = [
]

second_dump_lines = [
]

data1 = parse_memory(first_dump_lines)
data2 = parse_memory(second_dump_lines)

diff_memory(data1, data2)
