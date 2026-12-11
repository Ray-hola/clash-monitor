#!/usr/bin/env python3
"""Alternate fresh curl requests and the persistent native health worker."""
import argparse
import asyncio
import json
import pathlib
import statistics
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'Sources'))
from health_probe import HealthProbe


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--samples', type=int, choices=range(1, 21), default=6)
    parser.add_argument('--warmup-attempts', type=int, choices=range(0, 7), default=0)
    args = parser.parse_args()
    worker = HealthProbe()
    records = dict(fresh=[], persistent=[])
    pids = set()

    async def fresh():
        start = time.perf_counter()
        process = await asyncio.create_subprocess_exec(
            '/usr/bin/curl', '-q', '-sS', '--proxy', 'http://127.0.0.1:7893',
            '--noproxy', '', '--connect-timeout', '4', '--max-time', '4',
            '-o', '/dev/null', '-w', '%{http_code}', 'https://claude.ai/robots.txt',
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        output, _ = await process.communicate()
        records['fresh'].append(dict(ok=process.returncode == 0 and output == b'200',
                                     ms=(time.perf_counter() - start) * 1000))

    async def persistent():
        start = time.perf_counter()
        failure = await worker.probe(7893, generation=0)
        if worker.process:
            pids.add(worker.process.pid)
        records['persistent'].append(dict(ok=failure is None,
                                          ms=(time.perf_counter() - start) * 1000))

    warmup = []
    try:
        for _ in range(args.warmup_attempts):
            await persistent()
            warmup.append(records['persistent'].pop())
            if warmup[-1]['ok']:
                break
        for index in range(args.samples):
            order = (fresh, persistent) if index % 2 == 0 else (persistent, fresh)
            for probe in order:
                await probe()
            print(f'Completed pair {index + 1}/{args.samples}', file=sys.stderr, flush=True)
    finally:
        await worker.close()
    report = dict(samples=args.samples, connection_budget_seconds=4,
                  observed_worker_pids=len(pids), warmup_requests=warmup, requests=records)
    for name, values in records.items():
        successes = [value['ms'] for value in values if value['ok']]
        report[name] = dict(successes=len(successes), failures=len(values) - len(successes),
                            median_success_ms=statistics.median(successes) if successes else None)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    asyncio.run(main())
