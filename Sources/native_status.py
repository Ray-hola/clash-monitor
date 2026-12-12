"""Darwin status probes for the signed app. Source-only runs retain the CLI probes."""
import ctypes
import pathlib
import struct


class DarwinStatus:
    def __init__(self, path):
        self.lib = ctypes.CDLL(str(path))
        self.alive = self.lib.cm_alive
        self.alive.argtypes = [ctypes.c_int, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_char_p]
        self.confirm_ps = self.lib.cm_confirm_ps
        self.confirm_ps.argtypes = [ctypes.c_int, ctypes.c_uint64, ctypes.c_int, ctypes.c_uint32, ctypes.c_uint32]
        self.lib.cm_processes.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self.lib.cm_interface.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_char_p), ctypes.c_int]
        self.record = struct.Struct('=6IQ')
        self.capacity = 2048

    def processes(self):
        while True:
            buffer = ctypes.create_string_buffer(self.capacity * self.record.size)
            count = self.lib.cm_processes(buffer, self.capacity)
            if count == -2 and self.capacity < 131072:
                self.capacity *= 2
                continue
            if not 0 < count <= self.capacity:
                raise ValueError('无法获取完整的系统进程身份快照')
            return self.record.iter_unpack(memoryview(buffer)[:count * self.record.size])

    def check_interface(self, device, tun):
        addresses = tun.get('inet4-address', []) + tun.get('inet6-address', [])
        encoded = [a.split('/')[0].encode() for a in addresses if isinstance(a, str) and '\0' not in a]
        items = (ctypes.c_char_p * len(encoded))(*encoded)
        status = self.lib.cm_interface(device.encode(), items, len(items))
        if status < 0:
            raise ValueError('无法读取 TUN 设备状态')
        if status == 0:
            raise ValueError('TUN 设备未就绪')
        if status != 2:
            raise ValueError('TUN 设备地址不匹配')


resources = pathlib.Path(__file__).resolve().parent
native = (DarwinStatus(resources.parent / 'Frameworks' / 'CMStatus.dylib')
          if resources.name == 'Resources' and resources.parent.name == 'Contents' else None)
