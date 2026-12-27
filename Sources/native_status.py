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
        self.lib.cm_audit_processes.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32,
                                                 ctypes.c_uint32, ctypes.POINTER(ctypes.c_int)]
        self.lib.cm_peers.argtypes = [ctypes.c_void_p, ctypes.c_uint16, ctypes.POINTER(ctypes.c_uint32)]
        self.lib.cm_outside_claude.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32,
                                               ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
        self.lib.cm_interface.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_char_p), ctypes.c_int]
        self.record = struct.Struct('=6IQ')
        self.capacity = 2048

    def snapshot(self, audit=None):
        while True:
            capacity = self.capacity
            buffer = ctypes.create_string_buffer(capacity * self.record.size)
            if audit is None:
                count = self.lib.cm_processes(buffer, capacity)
            else:
                count = self.lib.cm_audit_processes(buffer, capacity, *audit)
            if count == -2 and capacity < 131072:
                self.capacity = capacity * 2
                continue
            if not 0 < count <= capacity:
                raise ValueError('无法获取完整的系统进程身份快照')
            return buffer, count

    def processes(self):
        buffer, count = self.snapshot()
        return self.record.iter_unpack(memoryview(buffer)[:count * self.record.size])

    def audit_processes(self, uid, gid):
        # Never retain positive evidence on the instance or across samples.
        result = (ctypes.c_int * 2)(-1, 0)
        buffer, count = self.snapshot((uid, gid, result))
        index, status = result
        if index < -1 or index >= count:
            raise ValueError('进程身份快照索引无效')
        evidence = {} if index == -1 else {
            self.record.unpack_from(buffer, index * self.record.size): status}
        return self.record.iter_unpack(memoryview(buffer)[:count * self.record.size]), evidence

    def peers(self, uid, gid, port):
        totals = (ctypes.c_uint32 * 2)()
        partial = 0
        count = 0
        for row in self.processes():
            if row[2:6] != (uid, uid, gid, gid):
                continue
            count += 1
            if self.lib.cm_peers(self.record.pack(*row), port, totals):
                partial += 1
        return dict(processes=count, gateway=totals[0], other=totals[1], partial=partial)

    def outside_claude(self, uid, gid):
        buffer, count = self.snapshot()
        result = (ctypes.c_uint32 * count)()
        n = self.lib.cm_outside_claude(buffer, count, uid, gid, result)
        if not 0 <= n <= count:
            raise ValueError('无法读取进程签名标识')
        return sorted(result[:n])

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
