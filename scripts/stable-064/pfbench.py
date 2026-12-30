"""Read-only isolated PF worker comparison. Never open /dev/pf."""
from pathlib import Path
import ctypes,concurrent.futures,os,sys,time,statistics,resource,subprocess,json
from unittest.mock import patch
assert os.geteuid()!=0
folder=Path(__file__).resolve().parent
sys.path.insert(0,str(folder/'base/Sources'))
import firewall_watch as w
os.environ.pop("SDKROOT",None)
env=dict(os.environ,SDKROOT=subprocess.check_output(['/bin/bash',str(folder/'base/scripts/macos-sdk.sh')],text=True).strip(),MACOSX_DEPLOYMENT_TARGET='13.0')
child=str(folder/'sample')
(folder/'sample.c').write_text(r'''
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
int main(int n, char **v) {
    if (n==3 && !strcmp(v[1],"-s") && !strcmp(v[2],"info")) puts("Status: Enabled");
    else if(n==2 && !strcmp(v[1],"-sr")) puts("anchor \"com.apple/*\" all");
    else if(n==4 && !strcmp(v[1],"-a") && !strcmp(v[3],"-sr") && !strncmp(v[2],"com.apple/clashforclaude-",25)) {
        int uid=atoi(v[2]+25);
        if(uid==770) {usleep(1400000);return 1;}
        if(uid==771) return 1;
        if(uid==772) {puts("modified");return 0;}
        if(uid==773) return 0;
        if(uid==774) {for(int i=0;i<300000;i++)putchar('x');return 0;}
        if(uid!=501)return 1;
        puts("pass out quick on lo0 proto tcp test\nblock return out quick proto tcp test");
    }else return 1;
    return 0;
}
''')
src=(folder/'base/Sources/pf_reader.c').read_text()
(folder/'reader.c').write_text(src.replace('"/sbin/pfctl"',json.dumps(child)))
for args in [['sample.c','-o',child], ['-dynamiclib','reader.c','-o','reader.dylib']]:
    subprocess.run(['/usr/bin/xcrun','clang','-O3','-Wall','-Wextra','-Werror',*args],env=env,cwd=folder,check=True)
reader=ctypes.CDLL(str(folder/'reader.dylib')).cm_pf_read
reader.argtypes=[ctypes.c_int,ctypes.c_uint32,ctypes.c_void_p,ctypes.c_int]
assert w.native is None
orig=subprocess.run
def run(cmd,**kw):
    assert cmd[0]=='/sbin/pfctl'
    return orig([child,*cmd[1:]],**kw)
def childtime():
    c=resource.getrusage(resource.RUSAGE_CHILDREN)
    return c.ru_utime+c.ru_stime
anchor='com.apple/clashforclaude-501'
with patch.object(w.subprocess,'run',new=run),concurrent.futures.ThreadPoolExecutor(3) as pool:
    expected=w.signature(anchor)
    w._pf_reader=reader
    assert w.signature(anchor)==expected
    for uid in (770,771,772,773,774):
        start=time.monotonic()
        try: w.verify('com.apple/clashforclaude-'+str(uid),expected,pool)
        except (ValueError,w.PFReadTimeout) as e:
            assert (uid==770)==isinstance(e,w.PFReadTimeout)
            print(uid,type(e).__name__,round(time.monotonic()-start,3))
        else: raise AssertionError('unsafe reply accepted')
    for i in range(4):
        for label,fn in ([('063',None),('064',reader)] if i%2==0 else [('064',reader),('063',None)]):
            w._pf_reader=fn
            w.verify(anchor,expected,pool)
            values=[]
            start=time.process_time()
            kids=childtime()
            for _ in range(25):
                t=time.perf_counter()
                w.verify(anchor,expected,pool)
                values.append(1000*(time.perf_counter()-t))
                time.sleep(.025)
            print(json.dumps(dict(version=label,latencies=values,ms_per_audit=(time.process_time()-start)*40,child_ms=(childtime()-kids)*40)))
