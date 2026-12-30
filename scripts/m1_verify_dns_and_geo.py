#!/usr/bin/python3
"""Safe, non-destructive M-1 verification toolkit for DNS capture analysis, offline Mihomo geo checks, and Lite ZIP budgeting.

Safety invariants:
- Never invokes sudo, pfctl, osascript, or launchctl.
- Never modifies /Applications, ~/Applications, or ~/Library/Application Support/ClashForClaude.
- Never touches running Clash Monitor, Clash Verge, Mihomo, or Claude Desktop processes.
- Never connects to the internet by default; geo-check traps outbound geo URLs on loopback.
"""
from __future__ import annotations

import argparse
from collections import Counter
import contextlib
import hashlib
import http.client
import http.server
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import re
import shlex
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
import zipfile
import zlib

# 0.6.2 release & update caps from Sources/delivery.py and Sources/handoff.py
MIB = 1 << 20
DELIVERY_MAX_ARCHIVE_BYTES = 64 << 20        # Sources/delivery.py: MAX_ARCHIVE = 64 << 20
HANDOFF_MAX_UNPACK_BYTES = 160 << 20         # Sources/handoff.py: unpack() 160 MiB cap
HANDOFF_MAX_UNPACK_ENTRIES = 1024            # Sources/handoff.py: unpack() 1024 entry cap

# Measured 0.6.2 Lite ZIP reference baseline (Clash-Monitor-0.6.2-macOS-arm64.zip)
FALLBACK_LITE_ZIP_BYTES = 3179927
FALLBACK_LITE_UNPACKED_BYTES = 8563201
FALLBACK_LITE_ENTRIES = 65

RESERVED_GATEWAY_PORTS = {7893, 17893}
MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_LOG_LINES = 200

GEO_ASSET_NAMES = (
    'geoip.dat',
    'geosite.dat',
    'Country.mmdb',
    'country.mmdb',
    'ASN.mmdb',
    'asn.mmdb',
    'geoip.metadb',
)

ASSET_ERROR_PATTERNS = (
    re.compile(r'\b(geoip|geosite|mmdb|metadb|geodata|country\.mmdb|asn\.mmdb)\b', re.IGNORECASE),
    re.compile(r'\b(level=(error|fatal|panic)|fatal|can\'t initial|cannot initial|download.*fail|missing.*geo)\b', re.IGNORECASE),
    re.compile(r'\b(no such file or directory|failed to (load|download|open|init|initial))\b', re.IGNORECASE),
)

# Packet capture regexes for macOS tcpdump (-k INP -nn) and common text capture formats
TCPDUMP_LINE_RE = re.compile(
    r'^(?:(?P<ts>(?:\d{4}-\d{2}-\d{2}\s+)?\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+)?'
    r'(?:\((?P<meta>.*?)\)\s+)?'
    r'(?P<proto>IP6?)\s+'
    r'(?P<rest>.+)$'
)
FLOW_LINE_RE = re.compile(
    r'^(?P<src>\S+)\s+>\s+(?P<dst>\S+?):(?:\s+(?P<payload>.*)|)$'
)
COLON_FLOW_RE = re.compile(
    r'^(?:(?P<ts>(?:\d{4}-\d{2}-\d{2}\s+)?\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+)?'
    r'(?:\((?P<meta>.*?)\)\s+)?'
    r'(?P<src>(?:\[[0-9a-fA-F:]+\](?::\d+)?|[0-9a-fA-F.:-]+))\s*(?:->|>)\s*'
    r'(?P<dst>(?:\[[0-9a-fA-F:]+\](?::\d+)?|[0-9a-fA-F.:-]+?))(?::\s+(?P<payload>.*)|:?)$'
)
IPV4_DOT_PORT_RE = re.compile(r'^(\d{1,3}(?:\.\d{1,3}){3})\.(\d+|domain(?:-s)?)$')
IPV4_COLON_PORT_RE = re.compile(r'^(\d{1,3}(?:\.\d{1,3}){3}):(\d+|domain(?:-s)?)$')
IPV4_ONLY_RE = re.compile(r'^(\d{1,3}(?:\.\d{1,3}){3})$')
IPV6_DOT_PORT_RE = re.compile(r'^([0-9a-fA-F:]*:[0-9a-fA-F:]*)\.(\d+|domain(?:-s)?)$')
IPV6_BRACKET_PORT_RE = re.compile(r'^\[([0-9a-fA-F:]+)\]:(\d+|domain(?:-s)?)$')
IPV6_ONLY_RE = re.compile(r'^([0-9a-fA-F:]*:[0-9a-fA-F:]+)$')
HOST_DOT_PORT_RE = re.compile(r'^([A-Za-z0-9_.-]+)\.(\d+|domain(?:-s)?)$')
HOST_COLON_PORT_RE = re.compile(r'^([A-Za-z0-9_.-]+):(\d+|domain(?:-s)?)$')

IFACE_TOKEN_RE = re.compile(
    r'^(?:en|utun|lo|awdl|llw|bridge|ap|ipsec|anpi|gif|stf|pdp_ip|feth|vlan|pktap)\d*$'
)
PROC_META_RE = re.compile(r'\bproc\s+(.+?):(\d+)(?:,|$)')
PROC_NAME_ONLY_RE = re.compile(r'\bproc\s+([^,]+?)(?:,|$)')
DNS_QUERY_RE = re.compile(
    r'\b(A|AAAA|CNAME|HTTPS|SVCB|SRV|TXT|MX|NS|PTR|SOA|ANY|Type\d+)\?\s+([A-Za-z0-9_.-]+?)\.?(?:\s|\(|$)'
)
ICMP_V4_RE = re.compile(r'^ICMP\b', re.IGNORECASE)
ICMP_V6_RE = re.compile(r'^ICMP6\b', re.IGNORECASE)
ICMP_NDP_RE = re.compile(
    r'\b(neighbor solicitation|neighbor advertisement|router solicitation|router advertisement|multicast listener)\b',
    re.IGNORECASE,
)

# Clash/Mihomo fake-ip / TUN virtual DNS subnet (RFC 2544 benchmarking block)
TUN_FAKEIP_NET = ipaddress.ip_network('198.18.0.0/15')


def mib(byte_count: int) -> float:
    return round(byte_count / MIB, 3)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        while True:
            chunk = handle.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def inspect_binary_arch(path: Path) -> Dict[str, Any]:
    """Read-only inspection of Mach-O architecture (never executes the target)."""
    info: Dict[str, Any] = {
        'path': str(path),
        'size_bytes': path.stat().st_size,
        'size_mib': mib(path.stat().st_size),
        'sha256': sha256_file(path),
        'executable': os.access(path, os.X_OK),
        'archs': [],
        'is_macho': False,
        'is_script': False,
        'is_arm64': False,
    }
    with path.open('rb') as handle:
        header = handle.read(64)

    if header.startswith(b'#!'):
        info['is_script'] = True
        return info

    if len(header) >= 8:
        magic_le, cpu_le = struct.unpack_from('<II', header, 0)
        magic_be, nfat_be = struct.unpack_from('>II', header, 0)
        if magic_le == 0xfeedfacf:
            info['is_macho'] = True
            if cpu_le == 0x0100000c:
                info['archs'] = ['arm64']
            elif cpu_le == 0x01000007:
                info['archs'] = ['x86_64']
            else:
                info['archs'] = [f'cpu_0x{cpu_le:x}']
        elif magic_be in (0xcafebabe, 0xcafebabf):
            info['is_macho'] = True
            archs: List[str] = []
            entry_size = 20 if magic_be == 0xcafebabe else 32
            with path.open('rb') as handle:
                handle.seek(8)
                for _ in range(min(nfat_be, 16)):
                    entry = handle.read(entry_size)
                    if len(entry) < 4:
                        break
                    (cpu_type,) = struct.unpack_from('>I', entry, 0)
                    if cpu_type == 0x0100000c:
                        archs.append('arm64')
                    elif cpu_type == 0x01000007:
                        archs.append('x86_64')
                    else:
                        archs.append(f'cpu_0x{cpu_type:x}')
            info['archs'] = archs

    if platform.system() == 'Darwin' and Path('/usr/bin/lipo').is_file() and info['is_macho']:
        try:
            result = subprocess.run(
                ['/usr/bin/lipo', '-archs', str(path)],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if result.returncode == 0 and result.stdout.strip():
                info['archs'] = result.stdout.strip().split()
        except (OSError, subprocess.TimeoutExpired):
            pass

    info['is_arm64'] = 'arm64' in info['archs']
    return info


# ---------------------------------------------------------------------------
# Subcommand 1a: dns-plan
# ---------------------------------------------------------------------------

def build_dns_plan(interface: str, utun: str, output_dir: str) -> Dict[str, Any]:
    out = Path(output_dir)
    q_out = shlex.quote(str(out))
    q_iface = shlex.quote(interface)
    q_utun = shlex.quote(utun)
    script_rel = 'scripts/m1_verify_dns_and_geo.py'
    bpf = '(port 53 or port 853 or icmp or icmp6)'
    q_bpf = shlex.quote(bpf)
    log_pred = 'process == "mDNSResponder" OR subsystem == "com.apple.mDNSResponder"'
    q_log_pred = shlex.quote(log_pred)

    app_tcpdump_txt = shlex.quote(str(out / 'app-scope.tcpdump.txt'))
    app_log_txt = shlex.quote(str(out / 'app-scope.mdns.log'))
    tun_tcpdump_txt = shlex.quote(str(out / 'external-tun.tcpdump.txt'))
    tun_phys_txt = shlex.quote(str(out / 'external-tun-physical.tcpdump.txt'))
    tun_log_txt = shlex.quote(str(out / 'external-tun.mdns.log'))

    return {
        'tool': 'm1_verify_dns_and_geo',
        'subcommand': 'dns-plan',
        'executed': False,
        'safety_note': (
            'PRINT-ONLY PLAN. This command does not invoke sudo, tcpdump, pfctl, '
            'or log stream, and does not alter any running gateway or firewall rules.'
        ),
        'parameters': {
            'physical_interface': interface,
            'utun_interface': utun,
            'output_dir': str(out),
            'bpf_filter': bpf,
            'log_predicate': log_pred,
        },
        'preflight_readonly': [
            f'mkdir -p {q_out}',
            'route -n get default',
            'scutil --nwi',
            'scutil --dns',
            f'ifconfig {q_utun} 2>/dev/null || ifconfig -l',
        ],
        'modes': {
            'builtin_app_scope_no_tun': {
                'title': 'Mode A: Built-in App-Scope (no TUN, tun.enable=false, port 17893)',
                'terminal_1_tcpdump': (
                    f'sudo /usr/sbin/tcpdump -i pktap,all -k INP -nn -l {q_bpf} '
                    f'| tee {app_tcpdump_txt}'
                ),
                'terminal_2_log_stream': (
                    f'/usr/bin/log stream --info --style compact '
                    f'--predicate {q_log_pred} '
                    f'| tee {app_log_txt}'
                ),
                'analyze_command': (
                    f'/usr/bin/python3 {script_rel} analyze-capture '
                    f'--file {app_tcpdump_txt} --mode app-scope'
                ),
                'expected_observations': [
                    'Host default route stays on physical interface (e.g. en0); no Clash utun auto-route.',
                    'Managed apps (Claude Desktop / Claude Code / dedicated Chrome) must not emit direct non-proxy :53/:853 or unexpected ICMP.',
                    'If upstream proxy server uses a domain instead of an IP, bootstrap DNS from mihomo should be explicitly accounted for (no silent fallback to system DNS).',
                    'Unrelated host apps still use normal physical interface + system DNS; inspect mDNSResponder log stream separately for XPC-delegated queries.',
                ],
            },
            'external_tun_mode': {
                'title': 'Mode B: External TUN Mode (Clash Verge Rev, utun + auto-route=true, port 7893)',
                'terminal_1_tcpdump_all': (
                    f'sudo /usr/sbin/tcpdump -i pktap,all -k INP -nn -l {q_bpf} '
                    f'| tee {tun_tcpdump_txt}'
                ),
                'terminal_1b_tcpdump_physical_only': (
                    f'sudo /usr/sbin/tcpdump -i pktap,{q_iface} -k INP -nn -l {q_bpf} '
                    f'| tee {tun_phys_txt}'
                ),
                'terminal_2_log_stream': (
                    f'/usr/bin/log stream --info --style compact '
                    f'--predicate {q_log_pred} '
                    f'| tee {tun_log_txt}'
                ),
                'analyze_command': (
                    f'/usr/bin/python3 {script_rel} analyze-capture '
                    f'--file {tun_tcpdump_txt} --mode external-tun'
                ),
                'analyze_physical_command': (
                    f'/usr/bin/python3 {script_rel} analyze-capture '
                    f'--file {tun_phys_txt} --mode external-tun'
                ),
                'expected_observations': [
                    'Active utun interface captures system DNS/TUN traffic (e.g. 198.18.0.2:53 on utun*).',
                    f'Physical interface ({interface}) should show zero plaintext :53/:853 or routable ICMP bypasses outside explicit proxy bootstrap.',
                    'Compare external_dns_53, external_dot_853, and routable_icmp counts between Mode A and Mode B JSON reports.',
                ],
            },
        },
        'comparison_notes': [
            'Stop captures with Ctrl-C after running identical workloads in both modes.',
            'macOS PF user/group filters apply only to TCP/UDP sockets created directly by the scoped group, not ICMP or XPC-delegated mDNSResponder sockets.',
            'Run analyze-capture on each saved tcpdump text file to get a deterministic JSON breakdown of :53, :853, and ICMP packets.',
        ],
    }


def format_dns_plan_text(plan: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append('=== M-1 DNS & ICMP Verification Plan (macOS) ===')
    lines.append(plan['safety_note'])
    lines.append('')
    lines.append('0) Pre-flight Read-Only Network Snapshot (no sudo):')
    for cmd in plan['preflight_readonly']:
        lines.append(f'   {cmd}')
    lines.append('')

    mode_a = plan['modes']['builtin_app_scope_no_tun']
    lines.append(f"1) {mode_a['title']}")
    lines.append('   # Terminal 1 — Packet capture across all interfaces with PKTAP iface/proc/pid metadata:')
    lines.append(f"   {mode_a['terminal_1_tcpdump']}")
    lines.append('   # Terminal 2 — System DNS daemon (mDNSResponder) unified log stream:')
    lines.append(f"   {mode_a['terminal_2_log_stream']}")
    lines.append('   # Post-capture JSON analysis (no sudo):')
    lines.append(f"   {mode_a['analyze_command']}")
    lines.append('   # Expected observations:')
    for item in mode_a['expected_observations']:
        lines.append(f'   - {item}')
    lines.append('')

    mode_b = plan['modes']['external_tun_mode']
    lines.append(f"2) {mode_b['title']}")
    lines.append('   # Terminal 1a — Packet capture across all interfaces (physical + utun):')
    lines.append(f"   {mode_b['terminal_1_tcpdump_all']}")
    lines.append(f"   # Terminal 1b (optional) — Physical interface ({plan['parameters']['physical_interface']}) bypass check:")
    lines.append(f"   {mode_b['terminal_1b_tcpdump_physical_only']}")
    lines.append('   # Terminal 2 — System DNS daemon (mDNSResponder) unified log stream:')
    lines.append(f"   {mode_b['terminal_2_log_stream']}")
    lines.append('   # Post-capture JSON analysis (no sudo):')
    lines.append(f"   {mode_b['analyze_command']}")
    lines.append(f"   {mode_b['analyze_physical_command']}")
    lines.append('   # Expected observations:')
    for item in mode_b['expected_observations']:
        lines.append(f'   - {item}')
    lines.append('')

    lines.append('3) Comparison & Audit Notes:')
    for note in plan['comparison_notes']:
        lines.append(f'   - {note}')
    return '\n'.join(lines)


def cmd_dns_plan(args: argparse.Namespace) -> int:
    plan = build_dns_plan(args.interface, args.utun, args.output_dir)
    if args.json:
        print(json.dumps(plan, indent=2, ensure_ascii=False))
    else:
        print(format_dns_plan_text(plan))
    return 0


# ---------------------------------------------------------------------------
# Subcommand 1b: analyze-capture
# ---------------------------------------------------------------------------

def _port_str_to_int(port_text: str) -> Optional[int]:
    if port_text == 'domain':
        return 53
    if port_text == 'domain-s':
        return 853
    try:
        value = int(port_text)
    except ValueError:
        return None
    return value if 0 <= value <= 65535 else None


def parse_endpoint(token: str) -> Tuple[str, Optional[int]]:
    """Parse a tcpdump or host:port endpoint into (host, port) without mistaking IP octets for ports."""
    token = token.rstrip(',')
    for pattern in (
        IPV4_DOT_PORT_RE,
        IPV4_COLON_PORT_RE,
        IPV6_DOT_PORT_RE,
        IPV6_BRACKET_PORT_RE,
    ):
        match = pattern.match(token)
        if match:
            return match.group(1), _port_str_to_int(match.group(2))

    if IPV4_ONLY_RE.match(token) or IPV6_ONLY_RE.match(token):
        return token, None

    for pattern in (HOST_DOT_PORT_RE, HOST_COLON_PORT_RE):
        match = pattern.match(token)
        if match:
            port = _port_str_to_int(match.group(2))
            if port is not None:
                return match.group(1), port

    return token, None


def parse_pktap_meta(meta: Optional[str]) -> Tuple[Optional[str], Optional[str], Optional[int]]:
    if not meta:
        return None, None, None
    interface: Optional[str] = None
    process: Optional[str] = None
    pid: Optional[int] = None

    first_token = meta.split(',', 1)[0].strip()
    if IFACE_TOKEN_RE.match(first_token):
        interface = first_token

    proc_match = PROC_META_RE.search(meta)
    if proc_match:
        process = proc_match.group(1).strip()
        pid = int(proc_match.group(2))
    else:
        proc_only = PROC_NAME_ONLY_RE.search(meta)
        if proc_only:
            process = proc_only.group(1).strip()

    return interface, process, pid


def _is_loopback_host(host: str) -> bool:
    if host in ('localhost', '127.0.0.1', '::1'):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_tun_fakeip(host: str) -> bool:
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return isinstance(addr, ipaddress.IPv4Address) and addr in TUN_FAKEIP_NET


def classify_scope(interface: Optional[str], src_host: str, dst_host: str) -> str:
    if (interface and interface.startswith('lo')) or (
        _is_loopback_host(src_host) and _is_loopback_host(dst_host)
    ):
        return 'loopback'
    if (interface and interface.startswith('utun')) or _is_tun_fakeip(src_host) or _is_tun_fakeip(dst_host):
        return 'tunnel'
    return 'external'


def parse_proxy_ports(raw: str) -> List[int]:
    ports: List[int] = []
    for part in raw.split(','):
        part = part.strip()
        if not part:
            continue
        value = int(part)
        if not 1 <= value <= 65535:
            raise ValueError(f'Invalid proxy port: {value}')
        ports.append(value)
    return sorted(set(ports))


def analyze_capture_lines(
    lines: Iterable[str],
    source_name: str,
    mode: str = 'auto',
    proxy_ports: Sequence[int] = (7893, 17893),
    max_samples: int = 50,
) -> Dict[str, Any]:
    proxy_port_set = set(proxy_ports)
    total_lines = 0
    non_empty_lines = 0
    parsed_packets = 0
    unparsed_lines = 0
    proxy_loopback_packets = 0
    mdns_log_lines = 0

    def new_dns_bucket() -> Dict[str, Any]:
        return {
            'total': 0,
            'external': 0,
            'tunnel': 0,
            'loopback': 0,
            'by_interface': Counter(),
            'by_process': Counter(),
            'servers': Counter(),
            'queries': Counter(),
            'samples': [],
        }

    dns53 = new_dns_bucket()
    dot853 = new_dns_bucket()
    icmp_data: Dict[str, Any] = {
        'total': 0,
        'icmp_v4': 0,
        'icmp_v6': 0,
        'external': 0,
        'tunnel': 0,
        'loopback': 0,
        'link_local_ndp': 0,
        'routable': 0,
        'by_interface': Counter(),
        'by_process': Counter(),
        'peers': Counter(),
        'samples': [],
    }

    pending_header: Optional[Tuple[Optional[str], Optional[str], str]] = None

    for line_no, raw_line in enumerate(lines, start=1):
        total_lines += 1
        stripped = raw_line.strip()
        if not stripped:
            pending_header = None
            continue
        non_empty_lines += 1

        # Detect macOS `log stream` mDNSResponder lines if present
        if 'mDNSResponder' in stripped and not TCPDUMP_LINE_RE.match(stripped):
            mdns_log_lines += 1

        ts: Optional[str] = None
        meta: Optional[str] = None
        proto: Optional[str] = None
        flow_part: Optional[str] = None

        td_match = TCPDUMP_LINE_RE.match(stripped)
        if td_match:
            ts = td_match.group('ts')
            meta = td_match.group('meta')
            proto = td_match.group('proto')
            rest = td_match.group('rest')
            if ' > ' in rest:
                flow_part = rest
                pending_header = None
            else:
                # Verbose tcpdump (-v) header line; endpoints follow on the next indented line
                pending_header = (ts, meta, proto)
                continue
        elif pending_header is not None and ' > ' in stripped:
            ts, meta, proto = pending_header
            flow_part = stripped
            pending_header = None
        else:
            pending_header = None
            colon_match = COLON_FLOW_RE.match(stripped)
            if colon_match:
                ts = colon_match.group('ts')
                meta = colon_match.group('meta')
                src_token = colon_match.group('src')
                dst_token = colon_match.group('dst')
                payload = (colon_match.group('payload') or '').strip()
                src_host, src_port = parse_endpoint(src_token)
                dst_host, dst_port = parse_endpoint(dst_token)
                proto = 'IP6' if ':' in src_host or ':' in dst_host else 'IP'
            else:
                unparsed_lines += 1
                continue

        if flow_part is not None:
            flow_match = FLOW_LINE_RE.match(flow_part)
            if not flow_match:
                unparsed_lines += 1
                continue
            src_host, src_port = parse_endpoint(flow_match.group('src'))
            dst_host, dst_port = parse_endpoint(flow_match.group('dst'))
            payload = (flow_match.group('payload') or '').strip()

        parsed_packets += 1
        interface, process, pid = parse_pktap_meta(meta)
        iface_key = interface or 'unknown'
        proc_key = f'{process}:{pid}' if process and pid is not None else (process or 'unknown')
        scope = classify_scope(interface, src_host, dst_host)

        # Count loopback local-proxy packets if present in an unfiltered capture
        if (
            scope == 'loopback'
            and ((src_port in proxy_port_set) or (dst_port in proxy_port_set))
        ):
            proxy_loopback_packets += 1
            continue

        # Check DNS :53 and DoT :853
        matched_port: Optional[int] = None
        if dst_port == 53 or src_port == 53:
            matched_port = 53
        elif dst_port == 853 or src_port == 853:
            matched_port = 853

        if matched_port in (53, 853):
            bucket = dns53 if matched_port == 53 else dot853
            bucket['total'] += 1
            bucket[scope] += 1
            bucket['by_interface'][iface_key] += 1
            bucket['by_process'][proc_key] += 1

            server_ip = dst_host if dst_port == matched_port else src_host
            direction = 'query' if dst_port == matched_port else 'response'
            bucket['servers'][server_ip] += 1

            query_match = DNS_QUERY_RE.search(payload)
            query_info: Optional[str] = None
            if query_match:
                query_info = f'{query_match.group(1)} {query_match.group(2)}'
                bucket['queries'][query_info] += 1

            if len(bucket['samples']) < max_samples:
                bucket['samples'].append({
                    'line': line_no,
                    'timestamp': ts,
                    'interface': interface,
                    'process': process,
                    'pid': pid,
                    'scope': scope,
                    'direction': direction,
                    'src': f'{src_host}:{src_port}' if src_port is not None else src_host,
                    'dst': f'{dst_host}:{dst_port}' if dst_port is not None else dst_host,
                    'query': query_info,
                    'raw': stripped[:300],
                })
            continue

        # Check ICMP / ICMP6
        is_icmp4 = bool(ICMP_V4_RE.match(payload))
        is_icmp6 = bool(ICMP_V6_RE.match(payload))
        if is_icmp4 or is_icmp6:
            is_ndp = bool(is_icmp6 and ICMP_NDP_RE.search(payload))
            icmp_data['total'] += 1
            if is_icmp4:
                icmp_data['icmp_v4'] += 1
            else:
                icmp_data['icmp_v6'] += 1
            icmp_data[scope] += 1
            if is_ndp:
                icmp_data['link_local_ndp'] += 1
            elif scope != 'loopback':
                icmp_data['routable'] += 1

            icmp_data['by_interface'][iface_key] += 1
            icmp_data['by_process'][proc_key] += 1
            icmp_data['peers'][f'{src_host} -> {dst_host}'] += 1

            if len(icmp_data['samples']) < max_samples:
                icmp_data['samples'].append({
                    'line': line_no,
                    'timestamp': ts,
                    'interface': interface,
                    'process': process,
                    'pid': pid,
                    'scope': scope,
                    'protocol': 'ICMP6' if is_icmp6 else 'ICMP',
                    'is_link_local_ndp': is_ndp,
                    'src': src_host,
                    'dst': dst_host,
                    'raw': stripped[:300],
                })

    def finalize_dns_bucket(bucket: Dict[str, Any]) -> Dict[str, Any]:
        return {
            'total': bucket['total'],
            'external': bucket['external'],
            'tunnel': bucket['tunnel'],
            'loopback': bucket['loopback'],
            'by_interface': dict(bucket['by_interface'].most_common()),
            'by_process': dict(bucket['by_process'].most_common()),
            'unique_servers': dict(bucket['servers'].most_common()),
            'observed_queries': dict(bucket['queries'].most_common(50)),
            'samples': bucket['samples'],
        }

    external_dns_packets = dns53['external'] + dot853['external']
    all_dns_packets = dns53['total'] + dot853['total']
    non_proxy_dns_packets = (
        external_dns_packets if mode == 'external-tun' else (dns53['external'] + dns53['tunnel'] + dot853['external'] + dot853['tunnel'])
    )

    has_non_proxy_dns_53 = dns53['external'] > 0 or (mode == 'app-scope' and dns53['tunnel'] > 0)
    has_non_proxy_dot_853 = dot853['external'] > 0 or (mode == 'app-scope' and dot853['tunnel'] > 0)
    has_routable_icmp = icmp_data['routable'] > 0
    has_any_icmp = icmp_data['total'] > 0
    has_findings = has_non_proxy_dns_53 or has_non_proxy_dot_853 or has_routable_icmp

    notes: List[str] = []
    if parsed_packets == 0:
        if mdns_log_lines > 0:
            notes.append(
                'No tcpdump packet lines were parsed, but mDNSResponder log lines were detected. '
                'Pass the tcpdump text capture to inspect :53/:853 and ICMP packets.'
            )
        else:
            notes.append('Capture contained zero parseable packet lines.')
    if any(k.startswith('mDNSResponder') for k in dns53['by_process']) or any(
        k.startswith('mDNSResponder') for k in dot853['by_process']
    ):
        notes.append(
            'mDNSResponder DNS traffic observed. Cross-check against the paired `log stream` capture '
            'because PF group rules cannot attribute XPC-delegated mDNSResponder sockets.'
        )
    if mode == 'app-scope' and (dns53['external'] > 0 or dot853['external'] > 0):
        notes.append(
            'In Built-in App-Scope mode, unrelated host apps still use system DNS. Confirm via PKTAP '
            'process metadata (by_process) that no managed Claude/Chrome process emitted direct :53/:853.'
        )
    if mode == 'external-tun' and (dns53['external'] > 0 or dot853['external'] > 0):
        notes.append(
            'External (non-utun) :53/:853 traffic detected in External TUN mode; verify whether it is '
            'explicit proxy-server bootstrap DNS or an unintended TUN bypass.'
        )
    if icmp_data['routable'] > 0:
        notes.append(
            'Routable ICMP/ICMP6 traffic observed. Recall that macOS PF user/group rules cover only TCP/UDP '
            '(see docs/NETWORK-ISOLATION-AUDIT.md).'
        )

    verdict = (
        'empty_capture'
        if parsed_packets == 0
        else ('findings_detected' if has_findings else 'clean')
    )

    return {
        'tool': 'm1_verify_dns_and_geo',
        'subcommand': 'analyze-capture',
        'source': source_name,
        'mode': mode,
        'proxy_ports': list(proxy_ports),
        'summary': {
            'verdict': verdict,
            'total_lines': total_lines,
            'non_empty_lines': non_empty_lines,
            'parsed_packets': parsed_packets,
            'unparsed_lines': unparsed_lines,
            'proxy_loopback_packets': proxy_loopback_packets,
            'mdns_log_lines_seen': mdns_log_lines,
            'all_dns_53_853_packets': all_dns_packets,
            'external_dns_53_853_packets': external_dns_packets,
            'non_proxy_dns_packets': non_proxy_dns_packets,
            'icmp_total_packets': icmp_data['total'],
            'icmp_routable_packets': icmp_data['routable'],
            'has_non_proxy_dns_53': has_non_proxy_dns_53,
            'has_non_proxy_dot_853': has_non_proxy_dot_853,
            'has_routable_icmp': has_routable_icmp,
            'has_any_icmp': has_any_icmp,
            'has_findings': has_findings,
        },
        'dns_53': finalize_dns_bucket(dns53),
        'dot_853': finalize_dns_bucket(dot853),
        'icmp': {
            'total': icmp_data['total'],
            'icmp_v4': icmp_data['icmp_v4'],
            'icmp_v6': icmp_data['icmp_v6'],
            'external': icmp_data['external'],
            'tunnel': icmp_data['tunnel'],
            'loopback': icmp_data['loopback'],
            'link_local_ndp': icmp_data['link_local_ndp'],
            'routable': icmp_data['routable'],
            'by_interface': dict(icmp_data['by_interface'].most_common()),
            'by_process': dict(icmp_data['by_process'].most_common()),
            'unique_peers': dict(icmp_data['peers'].most_common(50)),
            'samples': icmp_data['samples'],
        },
        'notes': notes,
    }


def cmd_analyze_capture(args: argparse.Namespace) -> int:
    target: Optional[str] = None
    if args.file and args.capture_file and args.file != args.capture_file:
        print('Error: specify either positional capture_file or --file, not two different paths.', file=sys.stderr)
        return 1
    target = args.file or args.capture_file
    if not target:
        print('Error: capture file path is required (use positional path or --file PATH, or "-" for stdin).', file=sys.stderr)
        return 1

    try:
        proxy_ports = parse_proxy_ports(args.proxy_ports)
    except ValueError as exc:
        print(f'Error: {exc}', file=sys.stderr)
        return 1

    if args.max_samples < 0:
        print('Error: --max-samples must be >= 0.', file=sys.stderr)
        return 1

    if target == '-':
        raw_buf = getattr(sys.stdin, 'buffer', None)
        if raw_buf is not None:
            stream = io.TextIOWrapper(raw_buf, encoding='utf-8', errors='replace')
            try:
                report = analyze_capture_lines(
                    stream,
                    source_name='<stdin>',
                    mode=args.mode,
                    proxy_ports=proxy_ports,
                    max_samples=args.max_samples,
                )
            finally:
                with contextlib.suppress(Exception):
                    stream.detach()
        else:
            report = analyze_capture_lines(
                sys.stdin,
                source_name='<stdin>',
                mode=args.mode,
                proxy_ports=proxy_ports,
                max_samples=args.max_samples,
            )
    else:
        path = Path(target)
        if not path.is_file():
            print(f'Error: capture file not found: {path}', file=sys.stderr)
            return 1
        try:
            with path.open('r', encoding='utf-8', errors='replace') as handle:
                report = analyze_capture_lines(
                    handle,
                    source_name=str(path),
                    mode=args.mode,
                    proxy_ports=proxy_ports,
                    max_samples=args.max_samples,
                )
        except OSError as exc:
            print(f'Error reading {path}: {exc}', file=sys.stderr)
            return 1

    print(json.dumps(report, indent=2, ensure_ascii=False))
    if args.fail_on_findings and report['summary']['has_findings']:
        return 2
    return 0


# ---------------------------------------------------------------------------
# Subcommand 2: geo-check
# ---------------------------------------------------------------------------

class UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 client over a private AF_UNIX domain socket."""

    def __init__(self, socket_path: Path, timeout: float = 1.0) -> None:
        super().__init__('localhost', timeout=timeout)
        self._socket_path = str(socket_path)

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def allocate_ephemeral_loopback_port() -> int:
    for _ in range(32):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(('127.0.0.1', 0))
            port = int(sock.getsockname()[1])
        if port not in RESERVED_GATEWAY_PORTS:
            return port
    raise RuntimeError('Unable to allocate an ephemeral loopback port outside reserved gateway ports')


class OfflineTrapServer:
    """Loopback-only HTTP sinkhole that denies and records any outbound geo-asset fetch attempt."""

    def __init__(self) -> None:
        self.requests: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args: Any) -> None:
                return

            def _record_and_deny(self, method: str) -> None:
                entry = {
                    'timestamp_monotonic': round(time.monotonic(), 4),
                    'method': method,
                    'path': self.path,
                    'host': self.headers.get('Host', ''),
                }
                with parent._lock:
                    parent.requests.append(entry)
                body = b'blocked: offline geo-check verification mode\n'
                self.send_response(403, 'Offline Verification Mode')
                self.send_header('Content-Type', 'text/plain')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._record_and_deny('GET')

            def do_HEAD(self) -> None:
                self._record_and_deny('HEAD')

            def do_POST(self) -> None:
                self._record_and_deny('POST')

            def do_CONNECT(self) -> None:
                self._record_and_deny('CONNECT')

        self._server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self._server.daemon_threads = True
        self.port: int = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> 'OfflineTrapServer':
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)

    def snapshot(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self.requests)


def query_unix_controller(socket_path: Path, endpoint: str, timeout: float = 1.0) -> Tuple[int, Any]:
    conn = UnixHTTPConnection(socket_path, timeout=timeout)
    try:
        conn.request('GET', endpoint, headers={'Host': 'localhost'})
        resp = conn.getresponse()
        raw = resp.read(MAX_HTTP_RESPONSE_BYTES + 1)
        if len(raw) > MAX_HTTP_RESPONSE_BYTES:
            raise ValueError(f'Controller response exceeded {MAX_HTTP_RESPONSE_BYTES} bytes')
        text = raw.decode('utf-8', errors='replace')
        try:
            body: Any = json.loads(text) if text.strip() else None
        except json.JSONDecodeError:
            body = text
        return resp.status, body
    finally:
        conn.close()


def check_loopback_listener(port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=timeout):
            return True
    except OSError:
        return False


def build_offline_mihomo_config(
    port: int,
    sock_path: Path,
    trap_port: int,
    geodata_mode: bool,
    log_level: str,
) -> str:
    trap_base = f'http://127.0.0.1:{trap_port}'
    lines = [
        'mode: global',
        'allow-lan: false',
        'bind-address: "127.0.0.1"',
        f'mixed-port: {port}',
        'external-controller: ""',
        f'external-controller-unix: {json.dumps(str(sock_path))}',
        f'log-level: {json.dumps(log_level)}',
        'ipv6: false',
        'geo-auto-update: false',
        f'geodata-mode: {"true" if geodata_mode else "false"}',
        'geox-url:',
        f'  geoip: {json.dumps(trap_base + "/geoip.dat")}',
        f'  geosite: {json.dumps(trap_base + "/geosite.dat")}',
        f'  mmdb: {json.dumps(trap_base + "/geoip.metadb")}',
        f'  asn: {json.dumps(trap_base + "/ASN.mmdb")}',
        'tun:',
        '  enable: false',
        '  auto-route: false',
        'dns:',
        '  enable: false',
        'profile:',
        '  store-selected: false',
        '  store-fake-ip: false',
        'proxies: []',
        'proxy-groups: []',
        'rules:',
        '  - "MATCH,GLOBAL"',
        '',
    ]
    return '\n'.join(lines)


def extract_asset_errors(lines: Sequence[str]) -> List[str]:
    matches: List[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if any(pattern.search(stripped) for pattern in ASSET_ERROR_PATTERNS):
            matches.append(stripped)
    return matches


def _read_bounded_log_lines(path: Path, max_bytes: int = 2 * 1024 * 1024) -> List[str]:
    """Read at most `max_bytes` from a child log file so log floods cannot OOM the verifier."""
    try:
        with path.open('rb') as handle:
            data = handle.read(max_bytes)
        return data.decode('utf-8', errors='replace').splitlines()
    except OSError:
        return []


def _signal_process_group(proc: subprocess.Popen[bytes], sig: int) -> None:
    """Signal the child's entire session/process group (started via start_new_session=True)."""
    try:
        os.killpg(proc.pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        with contextlib.suppress(ProcessLookupError, OSError):
            if sig == signal.SIGKILL:
                proc.kill()
            else:
                proc.terminate()


def terminate_process(proc: subprocess.Popen[bytes], grace_seconds: float = 5.0) -> Dict[str, Any]:
    if proc.poll() is not None:
        return {
            'already_exited': True,
            'signal_sent': None,
            'forced_kill': False,
            'reaped': True,
            'exit_code': proc.returncode,
            'shutdown_latency_ms': 0.0,
        }

    t0 = time.perf_counter()
    forced = False
    reaped = True
    signal_sent = 'SIGTERM'
    _signal_process_group(proc, signal.SIGTERM)
    try:
        proc.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        forced = True
        signal_sent = 'SIGKILL'
        _signal_process_group(proc, signal.SIGKILL)
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            reaped = False
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        'already_exited': False,
        'signal_sent': signal_sent,
        'forced_kill': forced,
        'reaped': reaped,
        'exit_code': proc.returncode,
        'shutdown_latency_ms': elapsed_ms,
    }


def run_geo_check(
    mihomo_path: Path,
    timeout: float = 10.0,
    settle_ms: int = 300,
    geodata_mode: bool = False,
    log_level: str = 'info',
    allow_non_arm64: bool = False,
) -> Tuple[int, Dict[str, Any]]:
    if not math.isfinite(timeout) or timeout <= 0:
        return 1, {'error': f'Invalid --timeout value (must be finite > 0): {timeout}'}
    if settle_ms < 0:
        return 1, {'error': f'Invalid --settle-ms value (must be >= 0): {settle_ms}'}

    try:
        resolved = mihomo_path.expanduser().resolve()
    except OSError as exc:
        return 1, {'error': f'Failed to resolve Mihomo binary path: {exc}'}
    if not resolved.is_file():
        return 1, {'error': f'Mihomo binary not found: {resolved}'}
    if not os.access(resolved, os.X_OK):
        return 1, {'error': f'Mihomo binary is not executable: {resolved}'}

    try:
        binary_info = inspect_binary_arch(resolved)
    except OSError as exc:
        return 1, {'error': f'Failed to inspect Mihomo binary {resolved}: {exc}'}
    if binary_info['is_macho'] and not binary_info['is_arm64'] and not allow_non_arm64:
        return 1, {
            'error': f'Expected arm64 Mihomo binary, found archs={binary_info["archs"]}. Pass --allow-non-arm64 to override.',
            'binary': binary_info,
        }

    port = allocate_ephemeral_loopback_port()
    # Use /tmp so AF_UNIX socket path stays well below macOS's 104-byte sun_path limit.
    temp_root = '/tmp' if Path('/tmp').is_dir() else None

    with OfflineTrapServer() as trap, tempfile.TemporaryDirectory(prefix='m1-geo-', dir=temp_root) as tmp_str:
        tmpdir = Path(tmp_str)
        os.chmod(tmpdir, 0o700)

        config_path = tmpdir / 'config.yaml'
        sock_path = tmpdir / 'ctl.sock'
        stdout_path = tmpdir / 'stdout.log'
        stderr_path = tmpdir / 'stderr.log'

        config_text = build_offline_mihomo_config(
            port=port,
            sock_path=sock_path,
            trap_port=trap.port,
            geodata_mode=geodata_mode,
            log_level=log_level,
        )
        config_path.write_text(config_text, encoding='utf-8')
        os.chmod(config_path, 0o600)

        pre_existing_geo = [
            name for name in GEO_ASSET_NAMES if (tmpdir / name).exists()
        ]
        expected_files = {'config.yaml', 'ctl.sock', 'stdout.log', 'stderr.log'}

        trap_url = f'http://127.0.0.1:{trap.port}'
        child_env = {
            'HOME': str(tmpdir),
            'TMPDIR': str(tmpdir),
            'PATH': '/usr/bin:/bin',
            'HTTP_PROXY': trap_url,
            'HTTPS_PROXY': trap_url,
            'ALL_PROXY': trap_url,
            'http_proxy': trap_url,
            'https_proxy': trap_url,
            'all_proxy': trap_url,
            'NO_PROXY': '127.0.0.1,localhost,::1',
            'no_proxy': '127.0.0.1,localhost,::1',
        }

        proc: Optional[subprocess.Popen[bytes]] = None
        startup_latency_ms: Optional[float] = None
        configs_status: Optional[int] = None
        configs_response: Any = None
        version_status: Optional[int] = None
        version_response: Any = None
        listener_ready = False
        stayed_alive_after_settle = False
        timed_out = False
        exited_early = False
        shutdown_info: Dict[str, Any] = {}

        try:
            with stdout_path.open('wb') as out_fh, stderr_path.open('wb') as err_fh:
                t_start = time.perf_counter()
                try:
                    proc = subprocess.Popen(
                        [str(resolved), '-d', str(tmpdir), '-f', str(config_path)],
                        stdin=subprocess.DEVNULL,
                        stdout=out_fh,
                        stderr=err_fh,
                        cwd=str(tmpdir),
                        env=child_env,
                        start_new_session=True,
                    )
                except OSError as exc:
                    return 1, {
                        'error': f'Failed to spawn Mihomo binary {resolved}: {exc}',
                        'binary': binary_info,
                    }

                deadline = t_start + timeout
                while time.perf_counter() < deadline:
                    if proc.poll() is not None:
                        exited_early = True
                        break
                    if sock_path.exists():
                        try:
                            status, body = query_unix_controller(sock_path, '/configs', timeout=0.5)
                            if status == 200:
                                startup_latency_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
                                configs_status = status
                                configs_response = body
                                break
                        except (OSError, ValueError, http.client.HTTPException):
                            pass
                    time.sleep(0.015)

                if configs_status is None and not exited_early:
                    timed_out = True

                if configs_status == 200 and proc.poll() is None:
                    if settle_ms > 0:
                        settle_deadline = time.perf_counter() + (settle_ms / 1000.0)
                        while time.perf_counter() < settle_deadline:
                            if proc.poll() is not None:
                                exited_early = True
                                break
                            time.sleep(0.025)
                    stayed_alive_after_settle = proc.poll() is None

                    if stayed_alive_after_settle:
                        # Re-read /configs and optional /version after settle window
                        with contextlib.suppress(OSError, ValueError, http.client.HTTPException):
                            configs_status, configs_response = query_unix_controller(
                                sock_path, '/configs', timeout=1.0
                            )
                        with contextlib.suppress(OSError, ValueError, http.client.HTTPException):
                            version_status, version_response = query_unix_controller(
                                sock_path, '/version', timeout=1.0
                            )
                        listener_ready = check_loopback_listener(port, timeout=0.5)
        finally:
            if proc is not None:
                shutdown_info = terminate_process(proc)

        stdout_lines = _read_bounded_log_lines(stdout_path)
        stderr_lines = _read_bounded_log_lines(stderr_path)
        combined_logs = stdout_lines + stderr_lines
        missing_asset_errors = extract_asset_errors(combined_logs)
        trap_requests = trap.snapshot()

        actual_files = sorted(p.name for p in tmpdir.iterdir())
        unexpected_files = [name for name in actual_files if name not in expected_files]
        unexpected_geo_files = sorted(
            str(p.relative_to(tmpdir))
            for p in tmpdir.rglob('*')
            if p.is_file() and (
                p.name in GEO_ASSET_NAMES or p.name.endswith(('.mmdb', '.dat', '.metadb'))
            )
        )

    # Verify /configs response matches requested offline global + no-TUN settings
    config_assertions: Dict[str, Any] = {
        'configs_http_200': configs_status == 200,
        'mode_is_global': False,
        'tun_disabled': False,
        'allow_lan_false': False,
        'mixed_port_matches': False,
    }
    if isinstance(configs_response, dict):
        config_assertions['mode_is_global'] = str(configs_response.get('mode', '')).lower() == 'global'
        tun_obj = configs_response.get('tun')
        config_assertions['tun_disabled'] = (
            isinstance(tun_obj, dict) and tun_obj.get('enable') is False
        )
        config_assertions['allow_lan_false'] = configs_response.get('allow-lan') is False
        config_assertions['mixed_port_matches'] = configs_response.get('mixed-port') == port

    started_cleanly_offline = (
        len(pre_existing_geo) == 0
        and configs_status == 200
        and stayed_alive_after_settle
        and not exited_early
        and not timed_out
        and config_assertions['mode_is_global']
        and config_assertions['tun_disabled']
        and len(trap_requests) == 0
        and len(missing_asset_errors) == 0
        and len(unexpected_geo_files) == 0
    )

    report = {
        'tool': 'm1_verify_dns_and_geo',
        'subcommand': 'geo-check',
        'started_cleanly_offline': started_cleanly_offline,
        'startup_latency_ms': startup_latency_ms,
        'listener_ready': listener_ready,
        'stayed_alive_after_settle': stayed_alive_after_settle,
        'exited_early': exited_early,
        'timed_out': timed_out,
        'binary': binary_info,
        'isolation': {
            'zero_geo_files_before_start': len(pre_existing_geo) == 0,
            'ephemeral_loopback_port': port,
            'controller_transport': 'private_unix_socket_0700',
            'offline_trap_requests': trap_requests,
            'unexpected_files_created': unexpected_files,
            'unexpected_geo_files_created': unexpected_geo_files,
            'geodata_mode': geodata_mode,
        },
        'config_assertions': config_assertions,
        'controller': {
            'configs_status': configs_status,
            'configs_response': configs_response,
            'version_status': version_status,
            'version_response': version_response,
        },
        'missing_asset_errors': missing_asset_errors,
        'shutdown': shutdown_info,
        'logs': {
            'stdout_line_count': len(stdout_lines),
            'stderr_line_count': len(stderr_lines),
            'stdout': stdout_lines[:MAX_LOG_LINES],
            'stderr': stderr_lines[:MAX_LOG_LINES],
        },
    }
    return (0 if started_cleanly_offline else 2), report


def cmd_geo_check(args: argparse.Namespace) -> int:
    code, report = run_geo_check(
        mihomo_path=Path(args.mihomo),
        timeout=args.timeout,
        settle_ms=args.settle_ms,
        geodata_mode=args.geodata_mode,
        log_level=args.log_level,
        allow_non_arm64=args.allow_non_arm64,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return code


# ---------------------------------------------------------------------------
# Subcommand 3: zip-budget
# ---------------------------------------------------------------------------

def measure_deflate_bytes(path: Path, level: int = zlib.Z_DEFAULT_COMPRESSION) -> int:
    """Stream raw DEFLATE (matching zipfile.ZIP_DEFLATED) without holding the file in RAM."""
    compressor = zlib.compressobj(level, zlib.DEFLATED, -zlib.MAX_WBITS)
    total = 0
    with path.open('rb') as handle:
        while True:
            chunk = handle.read(1 << 20)
            if not chunk:
                break
            total += len(compressor.compress(chunk))
    total += len(compressor.flush())
    return total


def zip_entry_overhead(arcname: str) -> int:
    # Local file header (30 + n) + Central Directory header (46 + n)
    name_len = len(arcname.encode('utf-8'))
    return 76 + 2 * name_len


def find_local_lite_zip() -> Optional[Path]:
    repo_root = Path(__file__).resolve().parents[1]
    releases_dir = repo_root / 'build' / 'releases'
    if not releases_dir.is_dir():
        return None
    candidates = [
        p for p in releases_dir.glob('*/Clash-Monitor-*-macOS-arm64.zip')
        if p.is_file() and not p.name.endswith('-Full.zip')
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0]


def inspect_lite_zip(path: Path) -> Dict[str, Any]:
    with zipfile.ZipFile(path, 'r') as zf:
        infos = zf.infolist()
        unpacked = sum(info.file_size for info in infos)
        entries = len(infos)
        existing_mihomo = [
            info.filename for info in infos if Path(info.filename).name.lower() == 'mihomo'
        ]
    return {
        'path': str(path),
        'compressed_bytes': path.stat().st_size,
        'unpacked_bytes': unpacked,
        'entries': entries,
        'existing_mihomo_entries': existing_mihomo,
    }


def evaluate_zip_budget(
    mihomo_path: Path,
    lite_zip: Optional[Path] = None,
    extra_assets: Sequence[Path] = (),
    auto_detect_lite_zip: bool = True,
) -> Tuple[int, Dict[str, Any]]:
    try:
        resolved_mihomo = mihomo_path.expanduser().resolve()
    except OSError as exc:
        return 1, {'error': f'Failed to resolve Mihomo binary path: {exc}'}
    if not resolved_mihomo.is_file():
        return 1, {'error': f'Mihomo binary not found: {resolved_mihomo}'}

    try:
        binary_info = inspect_binary_arch(resolved_mihomo)
        mihomo_unpacked = binary_info['size_bytes']
        mihomo_arcname = 'Clash-Monitor-0.7.0-macOS-arm64/Clash Monitor.app/Contents/Helpers/mihomo'
        overhead = zip_entry_overhead(mihomo_arcname)
        mihomo_deflate_default = measure_deflate_bytes(resolved_mihomo, zlib.Z_DEFAULT_COMPRESSION) + overhead
        mihomo_deflate_max = measure_deflate_bytes(resolved_mihomo, 9) + overhead
    except OSError as exc:
        return 1, {'error': f'Failed to inspect or compress Mihomo binary {resolved_mihomo}: {exc}'}

    extra_items: List[Dict[str, Any]] = []
    extra_unpacked_total = 0
    extra_deflate_default_total = 0
    extra_deflate_max_total = 0

    for raw_asset in extra_assets:
        try:
            asset_path = raw_asset.expanduser().resolve()
        except OSError as exc:
            return 1, {'error': f'Failed to resolve extra asset path {raw_asset}: {exc}'}
        if not asset_path.is_file():
            return 1, {'error': f'Extra asset not found: {asset_path}'}
        try:
            asset_size = asset_path.stat().st_size
            asset_arc = f'Clash-Monitor-0.7.0-macOS-arm64/Clash Monitor.app/Contents/Resources/Mihomo/{asset_path.name}'
            asset_overhead = zip_entry_overhead(asset_arc)
            asset_default = measure_deflate_bytes(asset_path, zlib.Z_DEFAULT_COMPRESSION) + asset_overhead
            asset_max = measure_deflate_bytes(asset_path, 9) + asset_overhead
        except OSError as exc:
            return 1, {'error': f'Failed to read extra asset {asset_path}: {exc}'}
        extra_unpacked_total += asset_size
        extra_deflate_default_total += asset_default
        extra_deflate_max_total += asset_max
        extra_items.append({
            'path': str(asset_path),
            'name': asset_path.name,
            'unpacked_bytes': asset_size,
            'unpacked_mib': mib(asset_size),
            'compressed_default_bytes': asset_default,
            'compressed_default_mib': mib(asset_default),
            'compressed_max_bytes': asset_max,
            'compressed_max_mib': mib(asset_max),
        })

    baseline_source: str
    baseline: Dict[str, Any]
    zip_errors = (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, EOFError, struct.error)
    if lite_zip is not None:
        resolved_zip = lite_zip.expanduser().resolve()
        if not resolved_zip.is_file():
            return 1, {'error': f'Lite ZIP not found: {resolved_zip}'}
        try:
            baseline = inspect_lite_zip(resolved_zip)
        except zip_errors as exc:
            return 1, {'error': f'Invalid Lite ZIP {resolved_zip}: {exc}'}
        baseline_source = 'explicit_lite_zip'
    else:
        detected = find_local_lite_zip() if auto_detect_lite_zip else None
        if detected is not None:
            try:
                baseline = inspect_lite_zip(detected)
                baseline_source = 'auto_detected_local_lite_zip'
            except zip_errors:
                detected = None
        if detected is None:
            baseline = {
                'path': None,
                'compressed_bytes': FALLBACK_LITE_ZIP_BYTES,
                'unpacked_bytes': FALLBACK_LITE_UNPACKED_BYTES,
                'entries': FALLBACK_LITE_ENTRIES,
                'existing_mihomo_entries': [],
            }
            baseline_source = 'fallback_0_6_2_reference'

    est_compressed_default = baseline['compressed_bytes'] + mihomo_deflate_default + extra_deflate_default_total
    est_compressed_max = baseline['compressed_bytes'] + mihomo_deflate_max + extra_deflate_max_total
    est_unpacked = baseline['unpacked_bytes'] + mihomo_unpacked + extra_unpacked_total
    # +1 for mihomo binary, +1 for optional Mihomo directory entry, +len(extra_items)
    est_entries = baseline['entries'] + 2 + len(extra_items)

    compressed_headroom = DELIVERY_MAX_ARCHIVE_BYTES - est_compressed_default
    compressed_max_headroom = DELIVERY_MAX_ARCHIVE_BYTES - est_compressed_max
    unpacked_headroom = HANDOFF_MAX_UNPACK_BYTES - est_unpacked
    entries_headroom = HANDOFF_MAX_UNPACK_ENTRIES - est_entries

    within_compressed = est_compressed_default <= DELIVERY_MAX_ARCHIVE_BYTES
    within_unpacked = est_unpacked <= HANDOFF_MAX_UNPACK_BYTES
    within_entries = est_entries <= HANDOFF_MAX_UNPACK_ENTRIES
    within_all = within_compressed and within_unpacked and within_entries

    notes: List[str] = []
    if baseline['existing_mihomo_entries']:
        notes.append(
            f'Provided Lite ZIP already contains mihomo entries ({baseline["existing_mihomo_entries"]}); '
            'estimate adds the new mihomo on top without subtracting the old entry.'
        )
    if not within_compressed:
        notes.append(
            'Estimated compressed Lite ZIP exceeds 0.6.2 delivery.MAX_ARCHIVE (64 MiB); '
            '0.6.2 auto-updater will reject in-place download and require manual upgrade.'
        )
    if not within_unpacked:
        notes.append(
            'Estimated unpacked size exceeds 0.6.2 handoff.unpack cap (160 MiB); '
            '0.6.2 auto-updater will reject unpack.'
        )
    if binary_info['is_macho'] and not binary_info['is_arm64']:
        notes.append(f'Warning: Mihomo binary architectures are {binary_info["archs"]}, not arm64.')

    report = {
        'tool': 'm1_verify_dns_and_geo',
        'subcommand': 'zip-budget',
        'within_budget': within_all,
        'caps_0_6_2': {
            'compressed_cap_bytes': DELIVERY_MAX_ARCHIVE_BYTES,
            'compressed_cap_mib': mib(DELIVERY_MAX_ARCHIVE_BYTES),
            'compressed_cap_source': 'Sources/delivery.py:MAX_ARCHIVE (64 << 20)',
            'unpacked_cap_bytes': HANDOFF_MAX_UNPACK_BYTES,
            'unpacked_cap_mib': mib(HANDOFF_MAX_UNPACK_BYTES),
            'unpacked_cap_source': 'Sources/handoff.py:unpack (160 << 20)',
            'entries_cap': HANDOFF_MAX_UNPACK_ENTRIES,
            'entries_cap_source': 'Sources/handoff.py:unpack (1024)',
        },
        'baseline_lite_zip': {
            'source': baseline_source,
            'path': baseline['path'],
            'compressed_bytes': baseline['compressed_bytes'],
            'compressed_mib': mib(baseline['compressed_bytes']),
            'unpacked_bytes': baseline['unpacked_bytes'],
            'unpacked_mib': mib(baseline['unpacked_bytes']),
            'entries': baseline['entries'],
            'existing_mihomo_entries': baseline['existing_mihomo_entries'],
        },
        'mihomo': {
            'binary': binary_info,
            'unpacked_bytes': mihomo_unpacked,
            'unpacked_mib': mib(mihomo_unpacked),
            'compressed_default_bytes': mihomo_deflate_default,
            'compressed_default_mib': mib(mihomo_deflate_default),
            'compressed_max_bytes': mihomo_deflate_max,
            'compressed_max_mib': mib(mihomo_deflate_max),
            'deflate_ratio_default': round(mihomo_deflate_default / mihomo_unpacked, 4) if mihomo_unpacked else 0.0,
        },
        'extra_assets': extra_items,
        'estimate': {
            'compressed_default_bytes': est_compressed_default,
            'compressed_default_mib': mib(est_compressed_default),
            'compressed_default_utilization_pct': round(est_compressed_default * 100.0 / DELIVERY_MAX_ARCHIVE_BYTES, 2),
            'compressed_default_headroom_bytes': compressed_headroom,
            'compressed_default_headroom_mib': mib(compressed_headroom),
            'compressed_max_bytes': est_compressed_max,
            'compressed_max_mib': mib(est_compressed_max),
            'compressed_max_headroom_bytes': compressed_max_headroom,
            'compressed_max_headroom_mib': mib(compressed_max_headroom),
            'unpacked_bytes': est_unpacked,
            'unpacked_mib': mib(est_unpacked),
            'unpacked_utilization_pct': round(est_unpacked * 100.0 / HANDOFF_MAX_UNPACK_BYTES, 2),
            'unpacked_headroom_bytes': unpacked_headroom,
            'unpacked_headroom_mib': mib(unpacked_headroom),
            'entries': est_entries,
            'entries_headroom': entries_headroom,
        },
        'checks': {
            'within_64mib_compressed': within_compressed,
            'within_160mib_unpacked': within_unpacked,
            'within_1024_entries': within_entries,
        },
        'notes': notes,
    }
    return (0 if within_all else 2), report


def cmd_zip_budget(args: argparse.Namespace) -> int:
    code, report = evaluate_zip_budget(
        mihomo_path=Path(args.mihomo),
        lite_zip=Path(args.lite_zip) if args.lite_zip else None,
        extra_assets=[Path(p) for p in args.extra_asset],
        auto_detect_lite_zip=not args.no_auto_lite_zip,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return code


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='m1_verify_dns_and_geo.py',
        description=(
            'Safe, non-destructive M-1 verification toolkit for DNS/ICMP capture planning & analysis, '
            'offline Mihomo geo-less startup verification, and 0.6.2 Lite ZIP size budgeting.'
        ),
        epilog=(
            'Exit codes: 0 = success / within budget / clean; '
            '1 = invalid arguments or file error; '
            '2 = verification check failed, over budget, or findings detected (--fail-on-findings).'
        ),
    )
    subparsers = parser.add_subparsers(dest='command', required=True)

    # 1a. dns-plan
    p_plan = subparsers.add_parser(
        'dns-plan',
        help='Print reproducible sudo tcpdump & log stream commands for Built-in App-Scope vs External TUN mode.',
    )
    p_plan.add_argument(
        '--interface',
        default='en0',
        help='Primary physical network interface for bypass checks (default: en0).',
    )
    p_plan.add_argument(
        '--utun',
        default='utun4',
        help='Expected External TUN interface name for preflight inspection (default: utun4).',
    )
    p_plan.add_argument(
        '--output-dir',
        default='/tmp/m1-dns-capture',
        help='Directory where manual captures will be saved (default: /tmp/m1-dns-capture).',
    )
    p_plan.add_argument(
        '--json',
        action='store_true',
        help='Emit the verification plan as structured JSON instead of plain text.',
    )
    p_plan.set_defaults(func=cmd_dns_plan)

    # 1b. analyze-capture
    p_analyze = subparsers.add_parser(
        'analyze-capture',
        help='Inspect a user-supplied text capture file for non-proxy DNS (:53/:853) and ICMP packets (JSON output).',
    )
    p_analyze.add_argument(
        'capture_file',
        nargs='?',
        help='Path to text capture file (or "-" for stdin).',
    )
    p_analyze.add_argument(
        '-f',
        '--file',
        dest='file',
        help='Alternative flag for capture file path (or "-" for stdin).',
    )
    p_analyze.add_argument(
        '--mode',
        choices=('auto', 'app-scope', 'external-tun'),
        default='auto',
        help='Capture mode context for interpretive notes (default: auto).',
    )
    p_analyze.add_argument(
        '--proxy-ports',
        default='7893,17893',
        help='Comma-separated loopback proxy ports to treat as proxy traffic (default: 7893,17893).',
    )
    p_analyze.add_argument(
        '--max-samples',
        type=int,
        default=50,
        help='Maximum sample packet records per category in JSON output (default: 50).',
    )
    p_analyze.add_argument(
        '--fail-on-findings',
        action='store_true',
        help='Return exit code 2 if non-proxy DNS (:53/:853) or routable ICMP packets are found.',
    )
    p_analyze.set_defaults(func=cmd_analyze_capture)

    # 2. geo-check
    p_geo = subparsers.add_parser(
        'geo-check',
        help='Spawn an arm64 Mihomo binary offline in an empty TemporaryDirectory with zero geo files and verify /configs.',
    )
    p_geo.add_argument(
        '--mihomo',
        required=True,
        help='Path to the arm64 Mihomo binary to test offline.',
    )
    p_geo.add_argument(
        '--timeout',
        type=float,
        default=10.0,
        help='Maximum seconds to wait for Mihomo Unix controller /configs readiness (default: 10.0).',
    )
    p_geo.add_argument(
        '--settle-ms',
        type=int,
        default=300,
        help='Milliseconds to observe Mihomo after /configs responds 200 before clean shutdown (default: 300).',
    )
    p_geo.add_argument(
        '--geodata-mode',
        action='store_true',
        help='Set geodata-mode: true in the minimal config (default: false).',
    )
    p_geo.add_argument(
        '--log-level',
        choices=('debug', 'info', 'warning', 'error', 'silent'),
        default='info',
        help='Mihomo log-level during offline check (default: info).',
    )
    p_geo.add_argument(
        '--allow-non-arm64',
        action='store_true',
        help='Allow non-arm64 Mach-O binaries (for cross-testing).',
    )
    p_geo.set_defaults(func=cmd_geo_check)

    # 3. zip-budget
    p_zip = subparsers.add_parser(
        'zip-budget',
        help='Estimate compressed Lite ZIP size against 0.6.2 64 MiB archive and 160 MiB unpacked caps.',
    )
    p_zip.add_argument(
        '--mihomo',
        required=True,
        help='Path to the Mihomo binary to budget into the Lite ZIP.',
    )
    p_zip.add_argument(
        '--lite-zip',
        default=None,
        help='Path to an existing baseline Lite ZIP (if omitted, auto-detects build/releases or uses 0.6.2 reference).',
    )
    p_zip.add_argument(
        '--extra-asset',
        action='append',
        default=[],
        help='Optional additional file (e.g. LICENSE or geo asset) to include in the budget (repeatable).',
    )
    p_zip.add_argument(
        '--no-auto-lite-zip',
        action='store_true',
        help='Do not auto-detect local build/releases Lite ZIP; use 0.6.2 reference baseline when --lite-zip is omitted.',
    )
    p_zip.set_defaults(func=cmd_zip_budget)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == '__main__':
    sys.exit(main())
