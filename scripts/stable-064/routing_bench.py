import os,ctypes,sys,statistics,time,re,subprocess,json,resource
from pathlib import Path
d=Path(__file__).resolve().parent
f=ctypes.CDLL(str(d/'CMStatus.dylib')).cm_ipv4_route
f.argtypes=(ctypes.c_char_p,ctypes.c_void_p,ctypes.c_int)
f.restype=ctypes.c_int
def child():
    t=resource.getrusage(resource.RUSAGE_CHILDREN)
    return t.ru_stime+t.ru_utime
def record(kind,ip):
    out=ctypes.create_string_buffer(16)
    before=child()+time.process_time()
    start=time.perf_counter()
    if kind=='064':
        code=f(ip.encode(),out,1900)
        assert code==1,code
        v=out.value
    else:
        a=subprocess.check_output(['/sbin/route','-n','get',ip],timeout=2)
        v=re.search(rb'interface:\s*(\S+)',a)[1]
    runtime=(time.perf_counter()-start)*1000
    return v,runtime,(time.process_time()+child()-before)*1000
for scenario in ['idle','burst']:
    for i in range(32):
        ip=['1.1.1.1','208.67.222.222','198.18.0.1','127.0.0.1'][i%4]
        v={k:record(k,ip) for k in (['063','064'] if i%2 else ['064','063'])}
        assert v['063'][0]==v['064'][0]
        print(json.dumps(dict(mode=scenario,old=v['063'][1:],new=v['064'][1:])),flush=True)
        if scenario=='idle':time.sleep(.06)
