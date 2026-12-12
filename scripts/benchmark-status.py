#!/usr/bin/python3
"""Alternate CLI and native probes on this Mac without touching network settings."""
import argparse
import json
import pathlib
import statistics
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'Sources'))
import guard
import firewall_watch
from native_status import DarwinStatus


def measure(fn, iterations):
    start = time.perf_counter_ns()
    for _ in range(iterations):
        result = fn()
    return result, (time.perf_counter_ns() - start) / iterations / 1000


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--samples', type=int, default=7)
    args = parser.parse_args()
    status = DarwinStatus(ROOT / 'build/Clash Monitor.app/Contents/Frameworks/CMStatus.dylib')
    app = guard.Application()
    app.children = {target: row['pid'] for target, row in guard.protected_instances().items()}
    trees = {impl: firewall_watch.ProcessTree(app.uid, app.identity) for impl in (None, status)}
    checks = [('tree', lambda: trees[firewall_watch.native].inspect(), 2, 20),
              ('tun', guard.inspect_tun, 5, 5)]
    if app.children:
        target = next(iter(app.children))
        checks.insert(0, ('alive', lambda: app.alive(target), 5, 1000))
    report = dict(samples=args.samples, units='microseconds')
    for key, probe, old_n, new_n in checks:
        values = {None: [], status: []}
        for n in range(args.samples):
            matched = []
            for impl in ([None, status] if n % 2 == 0 else [status, None]):
                guard.native = firewall_watch.native = impl
                result, elapsed = measure(probe, new_n if impl else old_n)
                values[impl].append(elapsed)
                matched.append(result)
            if matched[0] != matched[1] or (key == 'alive' and not matched[0]):
                raise RuntimeError(f'{key}: status changed or implementations disagree')
        before, after = (statistics.median(v) for v in values.values())
        report[key] = dict(cli_us=round(before, 3), native_us=round(after, 3),
                           ratio=round(before/after, 2))
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
