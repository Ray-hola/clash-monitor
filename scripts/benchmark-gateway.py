#!/usr/bin/env python3
"""Compare a Git baseline with the working tree using synthetic, local fixtures."""
import argparse
import asyncio
import json
import pathlib
import platform
import statistics
import subprocess
import sys
import tempfile
import time
import types
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'Sources'))
import guard


def baseline(ref):
    source = subprocess.check_output(
        ['git', 'show', f'{ref}:Sources/guard.py'], cwd=ROOT, text=True)
    module = types.ModuleType('baseline_guard')
    module.__file__ = str(ROOT / 'Sources/guard.py')
    exec(compile(source, module.__file__, 'exec'), module.__dict__)
    return module


def median_ms(call, samples, iterations=1):
    values = []
    for _ in range(samples):
        start = time.perf_counter()
        for _ in range(iterations):
            call()
        values.append((time.perf_counter() - start) * 1000 / iterations)
    return statistics.median(values)


def compare(previous, current):
    return dict(baseline_ms=previous, optimized_ms=current, speedup=previous / current)


async def relay(module):
    async def echo(reader, writer):
        try:
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    upstream = await asyncio.start_server(echo, '127.0.0.1', 0)
    gate = module.Gate(upstream.sockets[0].getsockname()[1])
    port = await gate.start()
    gate.healthy()
    reader, writer = await asyncio.open_connection('127.0.0.1', port)
    block = b'x' * 65536
    size = len(block) * 256

    async def send():
        for _ in range(256):
            writer.write(block)
            await writer.drain()

    async def receive():
        for _ in range(256):
            assert await reader.readexactly(len(block)) == block

    try:
        start = time.perf_counter()
        await asyncio.wait_for(asyncio.gather(send(), receive()), 8)
        return size / (time.perf_counter() - start) / (1024 * 1024)
    finally:
        writer.close()
        await writer.wait_closed()
        await gate.close()
        upstream.close()
        await upstream.wait_closed()
        await asyncio.sleep(0.01)


async def relay_samples(previous, samples):
    values = dict(baseline=[], optimized=[])
    for index in range(samples):
        order = [('baseline', previous), ('optimized', guard)]
        if index % 2:
            order.reverse()
        for label, module in order:
            values[label].append(await relay(module))
    return {key + '_mib_per_second': statistics.median(value) for key, value in values.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-ref', required=True)
    parser.add_argument('--samples', type=int, default=7)
    parser.add_argument('--depth', type=int, choices=range(1, 23), default=18)
    args = parser.parse_args()
    previous = baseline(args.baseline_ref)
    listeners = [dict(port=7893, listen='127.0.0.1', type='mixed', proxy='g0')]
    proxies = {}
    for level in range(args.depth):
        for prefix in ('g', 'h'):
            proxies[f'{prefix}{level}'] = dict(type='Selector', now=f'g{level+1}',
                                             all=[f'g{level+1}', f'h{level+1}'])
    proxies.update({f'g{args.depth}': dict(type='Vless'), f'h{args.depth}': dict(type='Vless')})
    del proxies['h0']
    result = dict(baseline_ref=args.baseline_ref, python=platform.python_version(),
                  platform=platform.system(), machine=platform.machine(), samples=args.samples)
    result[f'shared_proxy_graph_{len(proxies)}_nodes'] = compare(
        median_ms(lambda: previous.validate_entry(listeners, proxies), args.samples),
        median_ms(lambda: guard.validate_entry(listeners, proxies), args.samples, 1000))
    ordinary = {'g0': dict(type='Selector', now='node', all=['node']), 'node': dict(type='Vless')}
    result['simple_proxy_graph'] = compare(
        median_ms(lambda: previous.validate_entry(listeners, ordinary), args.samples, 1000),
        median_ms(lambda: guard.validate_entry(listeners, ordinary), args.samples, 1000))
    with tempfile.TemporaryDirectory(prefix='clash-monitor-benchmark-') as directory:
        config = pathlib.Path(directory, 'config.yaml')
        config.write_text(json.dumps(dict(listeners=listeners)))
        with patch.object(previous, 'CLASH_CONFIG', config), patch.object(guard, 'CLASH_CONFIG', config), \
                patch('managed_mihomo.selected', return_value=False):
            guard.entry_listeners()  # Warm the cache using only synthetic metadata.
            result['unchanged_listener_metadata'] = compare(
                median_ms(previous.entry_listeners, args.samples),
                median_ms(guard.entry_listeners, args.samples, 1000))
        guard.listener_json.cache_clear()
    result['loopback_relay_16_mib'] = asyncio.run(relay_samples(previous, args.samples))
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
