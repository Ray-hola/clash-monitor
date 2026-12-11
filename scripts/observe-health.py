#!/usr/bin/env python3
"""Observe an installed gateway for three minutes without changing network policy."""
import argparse
import json
import pathlib
import subprocess
import time
import sys
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parents[1]
SUPPORT = pathlib.Path.home() / 'Library/Application Support/ClashForClaude'
sys.path.insert(0, str(ROOT / 'Sources'))
from guard import PROBE_CYCLE_BUDGET, gateway_port


def health_workers():
    lock = subprocess.run(['/usr/sbin/lsof', '-t', str(SUPPORT / 'guard.lock')],
                          capture_output=True, text=True)
    parent = lock.stdout.strip()
    listing = subprocess.check_output(['/bin/ps', '-axo', 'pid=,ppid=,args='], text=True)
    workers = []
    for row in listing.splitlines():
        fields = row.strip().split(None, 2)
        if (len(fields) == 3 and fields[1] == parent
                and '/cfc-checks health --port ' in fields[2]):
            workers.append(int(fields[0]))
    return workers


def request(port):
    process = subprocess.run([
        '/usr/bin/curl', '-q', '-sS', '--proxy', f'http://127.0.0.1:{port}',
        '--noproxy', '', '--connect-timeout', '6', '--max-time', '8',
        '-o', '/dev/null', '-w', '%{http_code}', 'https://claude.ai/robots.txt',
    ], capture_output=True, text=True)
    return dict(ok=process.returncode == 0 and process.stdout == '200',
                http=process.stdout, exit=process.returncode)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--external-port', type=int, default=7897)
    args = parser.parse_args()
    port = gateway_port({})
    if not port or not health_workers():
        raise SystemExit('The installed gateway and its health worker must be running')
    log = SUPPORT / 'gateway.log'
    offset = log.stat().st_size
    start = time.monotonic()
    snapshots = []
    workers_seen = set()
    for index in range(7):
        if index:
            time.sleep(max(0, start + 30 * index - time.monotonic()))
        workers = health_workers()
        workers_seen.update(workers)
        snapshot = dict(at_seconds=round(time.monotonic() - start, 1),
                        worker_instances=len(workers), protected=request(port), external=request(args.external_port))
        snapshots.append(snapshot)
        print(json.dumps(snapshot), flush=True)
    with log.open('rb') as file:
        file.seek(offset)
        lines = file.read().decode(errors='replace').splitlines()
    blocks = Counter(line.split('网关阻断 · ', 1)[1].split(' · ')[0]
                     for line in lines if '网关阻断 · ' in line)
    report = dict(cycle_budget_seconds=PROBE_CYCLE_BUDGET, duration_seconds=round(time.monotonic() - start, 1),
                  samples=snapshots, distinct_workers=len(workers_seen), blocks=dict(blocks),
                  worker_starts=sum('原生健康检测连接池已启动' in line for line in lines),
                  native_retries=sum('HTTPS 探测重试成功' in line for line in lines))
    path = ROOT / 'docs/benchmarks/health-observation-0.5.11.json'
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    print('Observation complete', json.dumps({key: value for key, value in report.items()
                                            if key != 'samples'}), flush=True)


if __name__ == '__main__':
    main()
