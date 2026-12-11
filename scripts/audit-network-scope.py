#!/usr/bin/python3
"""Isolated macOS PF audit; only loopback ICMP payloads, no app-policy changes."""
import argparse
import grp
import json
import os
import pathlib
import pwd
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'Sources'))
import firewall


def icmp_probe(account, gid):
    firewall.drop_identity(account, gid)
    marker = b'clash-monitor-local-isolation-audit'
    result = dict(socket_created=False, send_succeeded=False, echo_received=False)
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        result['socket_created'] = True
        sock.settimeout(1)
        packet = struct.pack('!BBHHH', 8, 0, 0, 1234, 1) + marker
        padded = packet + b'\0' * (len(packet) % 2)
        total = sum(struct.unpack('!%dH' % (len(padded) // 2), padded))
        while total >> 16:
            total = (total & 65535) + (total >> 16)
        packet = packet[:2] + struct.pack('!H', (~total) & 65535) + packet[4:]
        sock.sendto(packet, ('127.0.0.1', 0))
        result['send_succeeded'] = True
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            data, address = sock.recvfrom(4096)
            offset = (data[0] & 15) * 4 if data[0] >> 4 == 4 else 0
            if address[0] == '127.0.0.1' and data[offset] == 0 and marker in data:
                result['echo_received'] = True
                break
    except OSError as error:
        result['error'] = type(error).__name__
    finally:
        if sock is not None:
            sock.close()
    return result


def child_probe(account, gid):
    result = subprocess.run(['/bin/launchctl', 'asuser', str(account.pw_uid),
        '/usr/bin/python3', '-I', str(pathlib.Path(__file__).resolve()), 'icmp',
        '--uid', str(account.pw_uid), '--gid', str(gid)],
        capture_output=True, text=True, timeout=5)
    if result.returncode:
        raise RuntimeError('ICMP audit child failed')
    return json.loads(result.stdout)


def audit(account):
    gid = 62000 + account.pw_uid
    try:
        grp.getgrgid(gid)
    except KeyError:
        pass
    else:
        raise RuntimeError('Audit group is already allocated')
    groups = subprocess.check_output(['/bin/ps', '-axo', 'gid=,rgid='], text=True).split()
    if str(gid) in groups:
        raise RuntimeError('Audit group is already in use by a process')
    uid = account.pw_uid
    active_anchor = f'com.apple/clashforclaude-{uid}'
    before = dict(status=firewall.pf('-s', 'info'),
                  rules=firewall.pf('-a', active_anchor, '-sr'))
    if 'Status: Enabled' not in before['status']:
        raise RuntimeError('Production PF is not enabled; audit refused')
    anchor = f'com.apple/clashforclaude-audit-{uid}-{os.getpid()}'
    servers = [socketserver.ThreadingTCPServer(('127.0.0.1', 0), firewall.Echo) for _ in range(2)]
    for server in servers:
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
    port, denied = [server.server_address[1] for server in servers]
    try:
        baseline = child_probe(account, account.pw_gid)
        firewall.apply_policy(gid, port, anchor)
        live = firewall.check_filter(account, gid, port, denied, echo=True, internet=True)
        isolated = child_probe(account, gid)
        servers[0].shutdown()
        servers[0].server_close()
        closed = firewall.check_filter(account, gid, port, denied, expect_gate=False, internet=True)
        return dict(version='0.5.12', tcp_udp_checks=live, gateway_closed_checks=closed,
                    icmp_baseline=baseline, icmp_isolated=isolated,
                    non_tcp_udp_bypass_demonstrated=baseline['echo_received'] and isolated['echo_received'])
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        firewall.pf('-a', anchor, '-F', 'rules')
        after = dict(status=firewall.pf('-s', 'info'), rules=firewall.pf('-a', active_anchor, '-sr'))
        if before['rules'] != after['rules'] or 'Status: Enabled' not in after['status']:
            raise RuntimeError('Production policy changed during audit; do not report success')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['audit', 'icmp'])
    parser.add_argument('--uid', type=int, required=True)
    parser.add_argument('--gid', type=int)
    args = parser.parse_args()
    if os.geteuid() != 0 or not 500 <= args.uid < 2500:
        raise ValueError('Root authorization and a valid desktop user are required')
    account = pwd.getpwuid(args.uid)
    if args.mode == 'icmp':
        if args.gid not in (account.pw_gid, 62000 + args.uid):
            raise ValueError('Invalid audit identity')
        report = icmp_probe(account, args.gid)
    else:
        report = audit(account)
        report['production_rules_unchanged'] = True
        report['production_pf_still_enabled'] = True
    print(json.dumps(report, ensure_ascii=False))


if __name__ == '__main__':
    main()
