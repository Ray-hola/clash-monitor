#!/usr/bin/env python3
"""Observe installed 0.5.12 without changing host routes or proxy configuration."""
import concurrent.futures
import json
import pathlib
import re
import subprocess
import time
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parents[1]
SUPPORT = pathlib.Path.home() / 'Library/Application Support/ClashForClaude'


def workers():
    parent = subprocess.check_output(['/usr/sbin/lsof', '-t', str(SUPPORT / 'guard.lock')], text=True).strip()
    listing = subprocess.check_output(['/bin/ps', '-axo', 'pid=,ppid=,args='], text=True)
    found = dict(health=[], exit=[])
    for row in listing.splitlines():
        fields = row.strip().split(None, 2)
        if len(fields) != 3 or fields[1] != parent:
            continue
        for name, command in [('health', '/cfc-checks health --port '), ('exit', '/cfc-checks vpn-serve --port ')]:
            if command in fields[2]: found[name].append(int(fields[0]))
    return found


def request(port, url):
    result = subprocess.run(['/usr/bin/curl', '-q', '-sS', '--proxy', f'http://127.0.0.1:{port}',
        '--noproxy', '', '--connect-timeout', '4', '--max-time', '6', '-o', '/dev/null',
        '-w', '%{http_connect} %{http_code}', url], capture_output=True, text=True)
    return dict(exit=result.returncode, response=result.stdout)


def main():
    installed = pathlib.Path.home() / 'Applications/Clash Monitor.app'
    import plistlib
    info = plistlib.loads((installed / 'Contents/Info.plist').read_bytes())
    if info['CFBundleShortVersionString'] != '0.5.12':
        raise SystemExit('Install 0.5.12 first')
    port = json.loads((SUPPORT / 'gateway.json').read_text())['port']
    if not workers()['exit']:
        raise SystemExit('Installed exit worker must be running')
    log = SUPPORT / 'gateway.log'
    offset, start = log.stat().st_size, time.monotonic()
    seen = dict(health=set(), exit=set())
    samples = []
    with concurrent.futures.ThreadPoolExecutor() as pool:
        for index in range(7):
            if index: time.sleep(max(0, start + index * 30 - time.monotonic()))
            found = workers()
            for key in seen: seen[key].update(found[key])
            protected = pool.submit(request, port, 'https://claude.ai/robots.txt')
            external = pool.submit(request, 7897, 'http://example.com/')
            sample = dict(at_seconds=round(time.monotonic() - start, 1),
                workers={key: len(value) for key, value in found.items()},
                protected_https=protected.result(), external_http=external.result())
            samples.append(sample)
            print(json.dumps(sample), flush=True)
    with log.open('rb') as file:
        file.seek(offset)
        lines = file.read().decode(errors='replace').splitlines()
    blocks = Counter(line.split('网关阻断 · ', 1)[1].split(' · ')[0] for line in lines if '网关阻断 · ' in line)
    diagnostics = Counter()
    for line in lines:
        match = re.search(r'出口查询结果 · source=(.*?) kind=(.*?) http=', line)
        if match: diagnostics[' / '.join(match.groups())] += 1
    report = dict(version='0.5.12', duration_seconds=round(time.monotonic() - start, 1),
        samples=samples, distinct_workers={key: len(value) for key, value in seen.items()},
        exit_pool_starts=sum('出口检测连接池已启动' in line for line in lines),
        blocks=dict(blocks), diagnostics=dict(diagnostics),
        temporary_rounds=sum('出口查询有界重试' in line for line in lines),
        retained_connections=sum('沿用上次验证' in line and '原有效期不续期' in line for line in lines))
    output = ROOT / 'docs/benchmarks/exit-observation-0.5.12.json'
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    print('Complete', json.dumps({key: value for key, value in report.items() if key != 'samples'}, ensure_ascii=False), flush=True)


if __name__ == '__main__':
    main()
