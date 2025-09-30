import pefile

def parse_pe_from_bytes(data: bytes) -> pefile.PE:
    """
    从字节数组解析 PE 文件
    """
    return pefile.PE(data=data, fast_load=False)

def get_section_usage(name: str) -> str:
    """
    返回常见节区的作用说明
    """
    usage_map = {
        ".text": "代码区（程序指令）",
        ".rdata": "只读数据（常量/导入表）",
        ".data": "已初始化数据（全局变量）",
        ".pdata": "异常处理表（x64函数表）",
        ".rsrc": "资源（图标/字符串/版本信息）",
        ".reloc": "重定位信息（ASLR支持）",
    }
    return usage_map.get(name, "自定义节区")

def print_pe_info(pe: pefile.PE):
    """
    打印 PE 基本信息和节区表
    """
    print("=== PE 文件头信息 ===")
    print("入口点 (Entry Point):", hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
    print("镜像基址 (Image Base):", hex(pe.OPTIONAL_HEADER.ImageBase))
    print("代码段大小 (Size of Code):", hex(pe.OPTIONAL_HEADER.SizeOfCode))
    print("数据段大小 (Size of Initialized Data):", hex(pe.OPTIONAL_HEADER.SizeOfInitializedData))
    print("节数量 (Number of Sections):", pe.FILE_HEADER.NumberOfSections)
    print("机器类型 (Machine):", hex(pe.FILE_HEADER.Machine))

    print("\n=== 节区信息 ===")
    for section in pe.sections:
        name = section.Name.decode(errors="ignore").rstrip("\x00")
        rva = section.VirtualAddress
        real_addr = pe.OPTIONAL_HEADER.ImageBase + rva
        size = section.Misc_VirtualSize
        usage = get_section_usage(name)
        print(f"{name:8} RVA: {hex(rva):>8}  大小: {hex(size):>8}  内存地址: {hex(real_addr)}  --> {usage}")
