import psutil
import pymem
import time

# 配置参数
PROCESS_NAME = "Feed the Cups.exe"   # 目标进程名
BASE_ADDRESS = 0x7ff744725000        # 要监控的起始地址
SIZE = 0x1000                         # 读取的字节数，可以改大一些

def find_process(name):
    for proc in psutil.process_iter(['pid', 'name']):
        if proc.info['name'] == name:
            return proc.info['pid']
    return None

def main():
    pid = find_process(PROCESS_NAME)
    if not pid:
        print(f"找不到进程: {PROCESS_NAME}")
        return

    # 直接传 pid
    pm = pymem.Pymem(pid)
    print(f"已连接到 {PROCESS_NAME} (PID={pid})")

    prev_data = pm.read_bytes(BASE_ADDRESS, SIZE)

    while True:
        try:
            cur_data = pm.read_bytes(BASE_ADDRESS, SIZE)
            for i in range(0, SIZE, 4):  # 按 4 字节（int）比较
                addr = BASE_ADDRESS + i
                prev_int = int.from_bytes(prev_data[i:i+4], "little", signed=False)
                cur_int = int.from_bytes(cur_data[i:i+4], "little", signed=False)
                if prev_int != cur_int:
                    print(f"0x{addr:08X}: {prev_int:08X} -> {cur_int:08X}")
            prev_data = cur_data
            time.sleep(0.1)  # 100ms 一次
        except KeyboardInterrupt:
            print("退出程序")
            break

if __name__ == "__main__":
    main()
